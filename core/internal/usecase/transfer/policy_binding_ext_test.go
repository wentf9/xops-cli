package transfer_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

func mustAdHocTransferPlan(t *testing.T, slotLabel, rawHost string, port uint16) plan.SealedConnectionPlan {
	t.Helper()
	orig, err := option.ParseOriginalHost(rawHost)
	requireNoErr(t, err, "ParseOriginalHost")
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, port, unset, unset, unset, unset)
	requireNoErr(t, err, "ResolveEffectivePolicyWithOriginalHost")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, slotLabel, u, auth, pol)
	requireNoErr(t, err, "NewHopSpecFromAuth")
	pl, err := plan.SealConnectionPlan(hop)
	requireNoErr(t, err, "SealConnectionPlan")
	return pl
}

type policyBindingXfrRig struct {
	svc     *transfer.Service
	dialer  *multiHostRFSDialer
	opRead  *sim.SimOperatorReadFS
	cluster *sim.SimAuditCluster
	closeFn func()
}

func newPolicyBindingXfrRig(t *testing.T, profile gate.PolicyProfileKind, denyPattern string, threshold security.RiskLevel) policyBindingXfrRig {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(99)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	requireNoErr(t, err, "NewSinkFromEntropy")
	t.Cleanup(func() { _ = sink.Close() })
	var ovOpt algebraic.Option[security.NodeOverrides]
	if denyPattern != "" {
		rule, rErr := security.NewNodeOverrideRuleWithFloor(denyPattern, security.RiskSafe, security.DecisionKindDeny)
		requireNoErr(t, rErr, "NewNodeOverrideRuleWithFloor")
		ov, oErr := security.NewNodeOverrides(rule)
		requireNoErr(t, oErr, "NewNodeOverrides")
		ovOpt = algebraic.Some(ov)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: threshold,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     ovOpt,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   profile,
		Policy:    pol,
		Clock:     clk,
		Entropy:   rng.Fork(),
		AuditSink: sink,
	})
	requireNoErr(t, err, "NewGate")
	dialer := newMultiHostRFSDialer(clk)
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	requireNoErr(t, err, "NewPool")
	opRead := sim.NewSimOperatorReadFS()
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(), OperatorReadFS: opRead,
	})
	requireNoErr(t, err, "NewService")
	return policyBindingXfrRig{
		svc: svc, dialer: dialer, opRead: opRead, cluster: cluster,
		closeFn: func() { _ = p.Close() },
	}
}

// TestTransfer_PolicyBinding_BatchSCP_Relay_AndSingleTargetAdHocDeny 验证方案一 P0-1 及同源盲区：
//  1. BatchSCPUpload 含非 22 端口/大写域名 AdHoc 合成槽位（adhoc-slot-2222 -> PROD.EXAMPLE.COM:2222）时，
//     必须经 plan.MergePolicySubjects 将真实主机名注入 NodeIDs 并被 prod.example.com=deny 拦截；
//  2. RelayRemoteTransfer 双端任一端为非 22/大写 AdHoc 目标时均经 MergePolicySubjects 注入并拦截；
//  3. 单目标 ReadFile/Stat 及非 DirectOperator Round-2 规范化均经 plan.BindPlanTarget 携带并保留 NodeIDs。
func TestTransfer_PolicyBinding_BatchSCP_Relay_AndSingleTargetAdHocDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newPolicyBindingXfrRig(t, gate.PolicyProfileDirectOperator, "prod.example.com", security.RiskDangerous)
	defer rig.closeFn()

	srcLocal := mustLocalSource(t, "/local/deploy.bin")
	requireNoErr(t, rig.opRead.PutFile(srcLocal, []byte("payload")), "PutFile")
	srcSpec, err := transfer.NewOperatorUploadSource(srcLocal, pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")

	prodAdHocPlan := mustAdHocTransferPlan(t, "adhoc-slot-2222", "PROD.EXAMPLE.COM", 2222)
	devAdHocPlan := mustAdHocTransferPlan(t, "adhoc-dev-2222", "DEV.EXAMPLE.COM", 2222)

	// 1. P0-1：BatchSCPUpload 合成槽位 ID 不匹配 prod.example.com，但策略主体集必须命中 deny。
	slotProd, _ := inventory.ParseNodeID("adhoc-slot-2222")
	slotDev, _ := inventory.ParseNodeID("adhoc-dev-2222")
	if _, err := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: slotDev, Plan: devAdHocPlan},
			{NodeID: slotProd, Plan: prodAdHocPlan},
		},
		Source:     srcSpec,
		RemoteDest: mustRemotePath(t, "/opt/deploy.bin"),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("P0-1 BatchSCPUpload AdHoc 非 22/大写域名必须命中 deny，实际=%v", err)
	}

	// 2. RelayRemoteTransfer：目标端为受限 AdHoc 时必须命中 deny。
	if _, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: devAdHocPlan, SrcNodeID: "adhoc-dev-2222", SrcPath: mustRemotePath(t, "/src/a.bin"),
		DstPlan: prodAdHocPlan, DstNodeID: "adhoc-slot-2222", DstPath: mustRemotePath(t, "/dst/a.bin"),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("RelayRemoteTransfer AdHoc 目的端必须命中 deny，实际=%v", err)
	}

	// 3. 单目标 ReadFile：经 plan.BindPlanTarget 注入 GateNodeIDs 并命中 deny。
	if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: prodAdHocPlan, NodeID: "adhoc-slot-2222"},
		Path:     mustRemotePath(t, "/etc/hosts"),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("单目标 ReadFile AdHoc 必须命中 deny，实际=%v", err)
	}

	// 4. 非 DirectOperator 下单目标 Round-2 规范化（Stat）保留 AdHoc NodeIDs（含 dev.example.com）。
	strictRig := newPolicyBindingXfrRig(t, gate.PolicyProfileStrictAgent, "", security.RiskModerate)
	defer strictRig.closeFn()
	mustWriteRemote(t, strictRig.dialer.rfsForHost("dev.example.com"), "/tmp/ok.txt", []byte("hello"))
	_, err = strictRig.svc.Stat(ctx, transfer.StatRequest{
		CallBase:       transfer.CallBase{Plan: devAdHocPlan, NodeID: "adhoc-dev-2222"},
		Path:           mustRemotePath(t, "/tmp/ok.txt"),
		FollowSymlinks: true,
	})
	requireNoErr(t, err, "strict Stat(dev AdHoc)")
	foundCanonWithSubjects := false
	for _, e := range strictRig.cluster.Entries() {
		b := e.Binding()
		if b.Tool() == "sftp" && b.Action() == "stat" &&
			slices.Contains(b.NodeIDs(), "dev.example.com") &&
			slices.Contains(b.CanonicalPaths(), "/tmp/ok.txt") {
			foundCanonWithSubjects = true
			break
		}
	}
	if !foundCanonWithSubjects {
		t.Fatalf("strict_agent Round-2 规范化后的 OperationBinding 必须保留 AdHoc NodeIDs(dev.example.com)")
	}
}
