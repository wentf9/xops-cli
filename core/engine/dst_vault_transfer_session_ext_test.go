package engine_test

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	mcptools "github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestDST_VaultTransferAndSessionInvariants(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202620000)
	base := buildP2DSTBase(t)
	runEngineSeedsParallel(t, seeds, func(seed uint64) error {
		return runSingleP2DSTSeed(seed, base)
	})
}

type p2DSTBase struct {
	policy        gate.GuardrailPolicy
	srcPath       pathalg.RemotePath
	dstPath       pathalg.RemotePath
	privPol       inventory.PrivilegePolicy
	passRef       secret.Ref
	reencReq      ports.VaultReencryptRequest
	startFwdRaw   []byte
	listFwdRaw    []byte
	remoteSpillOK []byte
}

func buildP2DSTBase(t *testing.T) p2DSTBase {
	t.Helper()
	var rules []pathalg.ProtectedRule
	for _, pat := range gate.StrictDefaultProtectedPatterns() {
		r, _ := pathalg.ParseProtectedRule(pat)
		rules = append(rules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		ProtectedRules:    rules,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	srcP, _ := pathalg.ParseRemotePath("/srv/src.bin")
	dstP, _ := pathalg.ParseRemotePath("/work/dst.bin")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySudo, NonInteractive: true,
	})
	passRef, err := secret.ParseRef("sim-aes256gcm/sudo-pw")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	mustReq := func(id int64, tool string, args map[string]any) []byte {
		rawArgs, _ := protocol.MarshalCanonical(args)
		raw, _ := protocol.MarshalCanonical(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": jsontext.Value(rawArgs)},
		})
		return raw
	}
	return p2DSTBase{
		policy:   pol,
		srcPath:  srcP,
		dstPath:  dstP,
		privPol:  privPol,
		passRef:  passRef,
		reencReq: reencReq,
		startFwdRaw: mustReq(1, protocol.ToolNameTunnel, map[string]any{
			"action": "start_forward", "target": "ops@10.20.0.1:22",
			"direction": "local", "bind_addr": "127.0.0.1:19090", "target_addr": "10.0.0.2:80",
			"request_id": "dst-ttl-req", "ttl_seconds": 30,
		}),
		listFwdRaw: mustReq(3, protocol.ToolNameTunnel, map[string]any{
			"action": "list",
		}),
		remoteSpillOK: mustReq(2, protocol.ToolNameTerminalExec, map[string]any{
			"action": "exec", "target": "ops@10.20.0.1:22", "command": "echo dst",
			"max_inline_bytes": 1024, "spill_mode": "remote_cache",
		}),
	}
}

func runSingleP2DSTSeed(seed uint64, base p2DSTBase) error {
	rng := sim.NewSeededRand(seed)
	b0 := nextSeedByte(rng)
	switch int(b0) % 5 {
	case 0:
		return runDSTPrivSFTPFault(seed, rng, base, (b0>>3)&1 == 1)
	case 1:
		return runDSTRelayDualLeaseAbort(seed, rng, base, (b0>>3)&1 == 1)
	case 2:
		return runDSTVaultReencryptCrashRecovery(seed, rng, base, (b0>>3)&1 == 1)
	case 3:
		return runDSTTunnelTTLExpiryOrHalt(seed, rng, base, (b0>>3)&1 == 1)
	default:
		return runDSTRemoteSpillStrictAgent(seed, rng, base, (b0>>3)&1 == 1)
	}
}

func newP2DSTGatePool(
	rng *sim.SeededRand,
	clk *sim.SimClock,
	pol gate.GuardrailPolicy,
	prof gate.PolicyProfileKind,
	remoteFS *sim.SimRemoteFS,
) (*sim.SimAuditCluster, *sim.SimAuditSink, *gate.Gate, *pool.Pool, *fullFacadeDialer, error) {
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	dialer := &fullFacadeDialer{inner: sim.NewSimDialer(clk, rng.Fork()), remoteFS: remoteFS}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		_ = auditSink.Close()
		return nil, nil, nil, nil, nil, err
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
		OnHalt: func(gate.HaltInfo) { p.GateHalted(gate.ErrGateHalted) },
	})
	if err != nil {
		_ = p.Close()
		_ = auditSink.Close()
		return nil, nil, nil, nil, nil, err
	}
	return auditClust, auditSink, g, p, dialer, nil
}

func mustDSTPlan(ip string) (res ucinv.ResolvedTarget, err error) {
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{Store: invStore})
	if err != nil {
		return res, err
	}
	return invSvc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{Target: "ops@" + ip + ":22"})
}

func runDSTPrivSFTPFault(_ uint64, rng *sim.SeededRand, base p2DSTBase, injectFault bool) error {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	remoteFS := sim.NewSimRemoteFS(clk)
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	_ = remoteFS.MkdirAll(ctx, srvDir, 0o755)
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	_, _ = remoteFS.WriteFileAtomic(ctx, base.srcPath, wSpec, strings.NewReader("priv-secret-file"))

	privRFS := sim.NewSimPrivilegedRemoteFS(sim.NewSimPrivilegeEscalator(), remoteFS)
	if injectFault {
		privRFS.Faults().InjectOnce("priv.remotefs", ports.ErrDialFailed)
	}
	auditClust, auditSink, g, p, _, err := newP2DSTGatePool(rng, clk, base.policy, gate.PolicyProfileDirectOperator, remoteFS)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close(); _ = auditSink.Close() }()

	xfrSvc, err := uctrans.NewService(uctrans.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(), PrivilegedRemoteFS: privRFS,
	})
	if err != nil {
		return err
	}
	res, err := mustDSTPlan("10.20.0.1")
	if err != nil {
		return err
	}
	readRes, rErr := xfrSvc.ReadFile(ctx, uctrans.ReadFileRequest{
		CallBase: uctrans.CallBase{
			Plan: res.Plan(), NodeID: res.NodeID(),
			Privilege: uctrans.PrivilegeOptions{Policy: algebraic.Some(base.privPol)},
		},
		Path: base.srcPath,
	})
	if injectFault {
		if rErr == nil {
			return errors.New("注入提权 SFTP 故障时期望 ReadFile 失败")
		}
	} else if rErr != nil || string(readRes.Content) != "priv-secret-file" {
		return fmt.Errorf("正常提权 SFTP ReadFile 失配: content=%q err=%w", string(readRes.Content), rErr)
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func runDSTRelayDualLeaseAbort(_ uint64, rng *sim.SeededRand, base p2DSTBase, sameHost bool) error {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	remoteFS := sim.NewSimRemoteFS(clk)
	for _, d := range []string{"/srv", "/work"} {
		rp, _ := pathalg.ParseRemotePath(d)
		_ = remoteFS.MkdirAll(ctx, rp, 0o755)
	}
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, _ = remoteFS.WriteFileAtomic(ctx, base.srcPath, wSpec, strings.NewReader("relay-dst-payload"))

	auditClust, auditSink, g, p, _, err := newP2DSTGatePool(rng, clk, base.policy, gate.PolicyProfileDirectOperator, remoteFS)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close(); _ = auditSink.Close() }()

	xfrSvc, err := uctrans.NewService(uctrans.ServiceConfig{Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		return err
	}
	srcT, err := mustDSTPlan("10.20.0.1")
	if err != nil {
		return err
	}
	dstIP, dstP := "10.20.0.2", base.dstPath
	if sameHost {
		dstIP, dstP = "10.20.0.1", base.srcPath
	} else {
		remoteFS.SetENOSPC(true)
	}
	dstT, err := mustDSTPlan(dstIP)
	if err != nil {
		return err
	}
	_, rErr := xfrSvc.RelayRemoteTransfer(ctx, uctrans.RelayRemoteTransferRequest{
		SrcPlan: srcT.Plan(), SrcNodeID: srcT.NodeID(), SrcPath: base.srcPath,
		DstPlan: dstT.Plan(), DstNodeID: dstT.NodeID(), DstPath: dstP,
		SymlinkPolicy: pathalg.SymlinkReject,
	})
	if rErr == nil {
		return errors.New("自拷贝或 ENOSPC 中继必须 fail-closed 报错")
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func setupDSTVaultWithSecret(ctx context.Context, rng *sim.SeededRand, ref secret.Ref) (*sim.SimVault, error) {
	vault := sim.NewUninitializedSimVault(rng.Fork())
	if err := secret.WithBytes([]byte("dst-pass"), func(box *secret.SecretBox) error { return vault.Init(ctx, box) }); err != nil {
		return nil, err
	}
	if err := secret.WithBytes([]byte("dst-pass"), func(box *secret.SecretBox) error { return vault.Unlock(ctx, box) }); err != nil {
		return nil, err
	}
	if err := secret.WithBytes([]byte("secret-val-1"), func(box *secret.SecretBox) error { return vault.PutAndVerify(ctx, ref, box) }); err != nil {
		return nil, err
	}
	return vault, nil
}

func runDSTVaultReencryptCrashRecovery(_ uint64, rng *sim.SeededRand, base p2DSTBase, injectCrash bool) error {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		return err
	}
	defer func() { _ = auditSink.Close() }()
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: base.policy, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	vault, err := setupDSTVaultWithSecret(ctx, rng, base.passRef)
	if err != nil {
		return err
	}
	if injectCrash {
		vault.Faults().InjectOnce("vault.reencrypt", ports.ErrCorruptData)
	}
	credSvc, err := uccred.NewService(uccred.ServiceConfig{
		Gate: g, Vault: vault, VaultControl: vault, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	beforeInsp, err := vault.Inspect(ctx)
	if err != nil {
		return err
	}
	rep, rErr := credSvc.ReencryptVaultFromBytes(ctx, uccred.VaultReencryptCallRequest{Request: base.reencReq}, []byte("dst-pass"))
	if err := verifyDSTReencryptOutcome(ctx, vault, beforeInsp.Generation(), rep, rErr, injectCrash); err != nil {
		return err
	}
	if err := verifyDSTVaultSecretIntact(ctx, vault, base.passRef); err != nil {
		return err
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func verifyDSTReencryptOutcome(ctx context.Context, vault *sim.SimVault, beforeGen uint64, rep ports.VaultReencryptReport, rErr error, injectCrash bool) error {
	if injectCrash {
		if rErr == nil {
			return errors.New("reencrypt 故障注入时期望返回错误")
		}
		afterInsp, _ := vault.Inspect(ctx)
		if afterInsp.Generation() != beforeGen {
			return fmt.Errorf("reencrypt 故障后代际不可漂移: before=%d after=%d", beforeGen, afterInsp.Generation())
		}
		return nil
	}
	if rErr != nil || rep.NewGeneration() != beforeGen+1 {
		return fmt.Errorf("reencrypt 正常轮换失配: rep=%+v err=%w", rep, rErr)
	}
	return nil
}

func verifyDSTVaultSecretIntact(ctx context.Context, vault *sim.SimVault, ref secret.Ref) error {
	var matched bool
	if err := secret.WithBytes([]byte("secret-val-1"), func(expected *secret.SecretBox) error {
		return vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			matched = box.Equal(expected)
			return nil
		})
	}); err != nil || !matched {
		return fmt.Errorf("reencrypt 后凭据损坏: matched=%v err=%w", matched, err)
	}
	return nil
}

func runDSTTunnelTTLExpiryOrHalt(_ uint64, rng *sim.SeededRand, base p2DSTBase, triggerHalt bool) error {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	remoteFS := sim.NewSimRemoteFS(clk)
	directPol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	auditClust, auditSink, g, p, _, err := newP2DSTGatePool(rng, clk, directPol, gate.PolicyProfileStrictAgent, remoteFS)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close(); _ = auditSink.Close() }()

	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	invSvc, _ := ucinv.NewService(ucinv.ServiceConfig{Store: invStore, Gate: g, Clock: clk, Entropy: rng.Fork()})
	sessSvc, _ := ucsess.NewService(ucsess.ServiceConfig{Gate: g, Pool: p, Clock: clk, Forwarder: sim.NewSimForwarder()})
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 8})
	if err != nil {
		return err
	}
	defer bus.Close()
	sub, err := bus.Subscribe()
	if err != nil {
		return err
	}
	defer sub.Close()
	srv, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: g, AllowOptionalReconciler: true, Inventory: invSvc, Session: sessSvc, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close(ctx) }()
	if _, err := srv.Prepare(ctx); err != nil {
		return err
	}
	rawResp, _, err := srv.HandleMessage(ctx, base.startFwdRaw)
	if err != nil || strings.Contains(string(rawResp), `"isError":true`) {
		return fmt.Errorf("start_forward 失败: resp=%s err=%w", string(rawResp), err)
	}
	if triggerHalt {
		return verifyDSTTunnelHalted(ctx, auditClust, auditSink, g, clk, srv, base.listFwdRaw)
	}
	clk.Advance(31 * time.Second)
	if err := verifyDSTTunnelTTLExpired(ctx, sub, srv, base); err != nil {
		return err
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func verifyDSTTunnelHalted(
	ctx context.Context,
	auditClust *sim.SimAuditCluster,
	auditSink *sim.SimAuditSink,
	g *gate.Gate,
	clk *sim.SimClock,
	srv *mcpruntime.Server,
	listFwdRaw []byte,
) error {
	auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			auditClust.SetENOSPC(true)
		}
	})
	bSpec, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityInspect, Tool: "dst", Action: "halt", NodeID: "n1",
	})
	gReq, _ := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding: bSpec, Risk: security.RiskSafe, ScopeSummary: "dst halt",
	})
	_ = gate.WithAuthorized[security.CapInspect](ctx, g, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error { return nil })
	auditSink.SetBoundaryHook(nil)
	auditClust.SetENOSPC(false)
	if !g.IsHalted() {
		return errors.New("期望 strict_agent 进入 Halted")
	}
	clk.Advance(31 * time.Second)
	haltResp, _, hErr := srv.HandleMessage(ctx, listFwdRaw)
	if hErr == nil && !strings.Contains(string(haltResp), `"error"`) && !strings.Contains(string(haltResp), `"isError":true`) {
		return fmt.Errorf("Halted 后后续 MCP 调用必须失败关闭: resp=%s", string(haltResp))
	}
	return nil
}

func verifyDSTTunnelTTLExpired(ctx context.Context, sub *events.SystemSubscription, srv *mcpruntime.Server, base p2DSTBase) error {
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		ev, ok, err := sub.Next(waitCtx)
		if err != nil || !ok {
			return fmt.Errorf("等待 tunnel_ttl_expired 事件失败: ok=%v err=%w", ok, err)
		}
		if dEv, okD := ev.(*events.DiagnosticEvent); okD && dEv.Code() == "tunnel_ttl_expired" {
			break
		}
	}
	listResp, _, err := srv.HandleMessage(ctx, base.listFwdRaw)
	if err != nil || !strings.Contains(string(listResp), `\"tunnels\":[]`) {
		return fmt.Errorf("TTL 到期后 tunnel/list 必须为空: resp=%s err=%w", string(listResp), err)
	}
	replayResp, _, err := srv.HandleMessage(ctx, base.startFwdRaw)
	if err != nil || !strings.Contains(string(replayResp), `"isError":true`) {
		return fmt.Errorf("TTL 到期后重放已关闭 request_id 必须被拒绝: resp=%s err=%w", string(replayResp), err)
	}
	return nil
}

func runDSTRemoteSpillStrictAgent(_ uint64, rng *sim.SeededRand, base p2DSTBase, spillFail bool) error {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	remoteFS := sim.NewSimRemoteFS(clk)
	auditClust, auditSink, g, p, dialer, err := newP2DSTGatePool(rng, clk, base.policy, gate.PolicyProfileStrictAgent, remoteFS)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close(); _ = auditSink.Close() }()

	big := strings.Repeat("Z", 3000)
	dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if spillFail {
			remoteFS.SetENOSPC(true)
		}
		_, _ = stdout.Write([]byte(big))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	invSvc, _ := ucinv.NewService(ucinv.ServiceConfig{Store: invStore, Gate: g, Clock: clk, Entropy: rng.Fork()})
	sessSvc, _ := ucsess.NewService(ucsess.ServiceConfig{Gate: g, Pool: p, Clock: clk})
	srv, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: g, AllowOptionalReconciler: true, Inventory: invSvc, Session: sessSvc, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close(ctx) }()
	if _, err := srv.Prepare(ctx); err != nil {
		return err
	}

	raw1, _, err := srv.HandleMessage(ctx, base.remoteSpillOK)
	if err != nil {
		return err
	}
	body1, err := parseDSTToolResultBody(raw1)
	if err != nil || body1["code"] != "elicitation_unsupported" || body1["approval_challenge"] != nil {
		return fmt.Errorf("Step 1 期望 elicitation_unsupported 且零 challenge，实际=%+v err=%w", body1, err)
	}
	if err := runDSTApprovedRemoteSpill(ctx, g, invSvc, sessSvc, clk, spillFail); err != nil {
		return err
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func runDSTApprovedRemoteSpill(
	ctx context.Context,
	g *gate.Gate,
	invSvc *ucinv.Service,
	sessSvc *ucsess.Service,
	clk *sim.SimClock,
	spillFail bool,
) error {
	reg, err := mcptools.NewRegistry(mcptools.RegistryConfig{
		Gate: g, Inventory: invSvc, Session: sessSvc, Clock: clk,
	})
	if err != nil {
		return err
	}
	defer reg.ClearTrackedHandles()
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	rawArgs2, _ := protocol.MarshalCanonical(map[string]any{
		"action": "exec", "target": "ops@10.20.0.1:22", "command": "echo dst",
		"max_inline_bytes": 1024, "spill_mode": "remote_cache",
	})
	res2, _, err := reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(rawArgs2), approver)
	if err != nil || res2.IsError {
		return fmt.Errorf("Step 2 显式审批调用失败: isErr=%v content=%s err=%w", res2.IsError, res2.StructuredContent, err)
	}
	var body2 map[string]any
	if err := jsonv2.Unmarshal(res2.StructuredContent, &body2); err != nil {
		return err
	}
	if body2["folded"] != true || body2["artifact_id"] == nil || approver.PromptCount() != 1 {
		return fmt.Errorf("Step 2 期望单次审批成功并折叠输出: prompts=%d body=%+v", approver.PromptCount(), body2)
	}
	if spillFail && body2["spill_error"] == nil {
		return fmt.Errorf("spillFail=true 期望非致命 spill_error: body=%+v", body2)
	}
	return nil
}

func parseDSTToolResultBody(rawResp []byte) (map[string]any, error) {
	var rpc struct {
		Result protocol.CallToolResult `json:"result"`
	}
	if err := jsonv2.Unmarshal(rawResp, &rpc); err != nil {
		return nil, err
	}
	if len(rpc.Result.Content) == 0 {
		return nil, errors.New("empty MCP tool content")
	}
	var body map[string]any
	if err := jsonv2.Unmarshal([]byte(rpc.Result.Content[0].Text), &body); err != nil {
		return nil, err
	}
	return body, nil
}
