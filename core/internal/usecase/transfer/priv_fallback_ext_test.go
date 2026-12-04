package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustPlanWithHostAuth(t *testing.T, nodeID, host string, auth inventory.AuthMethod, batchMode bool) plan.SealedConnectionPlan {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	requireNoErr(t, err, "ParseCanonicalHost")
	ep, err := netaddr.NewEndpoint(ch, 22)
	requireNoErr(t, err, "NewEndpoint")
	u, err := option.ParseUsername("ops")
	requireNoErr(t, err, "ParseUsername")
	cli := option.UnsetOptionLayer()
	if batchMode {
		cli = cli.WithBatchMode(true)
	}
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cli, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	requireNoErr(t, err, "ResolveEffectivePolicy")
	hop, err := plan.NewHopSpecFromAuth(0, nodeID, u, auth, eff)
	requireNoErr(t, err, "NewHopSpecFromAuth")
	cp, err := plan.SealConnectionPlan(hop)
	requireNoErr(t, err, "SealConnectionPlan")
	return cp
}

// TestTransfer_SudoLoginFallbackOnDemandBatchAndRelay 验证传输提权全路径：
//  1. 单机 SFTP ReadFile --sudo 自动复用登录密码（0 弹窗）；无登录密码在交互态按需弹窗、BatchMode 禁弹窗；
//  2. 批量 BatchSCPUpload 混合“登录密码节点 + 无密码需密节点”：登录密码节点并发通过，需密节点延迟到主协程单次提示重试，事件流确定性闭合；
//  3. RelayRemoteTransfer 双端提权：src 自动复用登录密码（0 弹窗），仅对无密码需密的 dst 弹 1 次密码框。
func TestTransfer_SudoLoginFallbackOnDemandBatchAndRelay(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("shared-sudo-pass")
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{
		profile:  gate.PolicyProfileDirectOperator,
		sudoPass: pass,
	})
	defer cleanup()

	loginRef, err := secret.ParseRef("vault/login-a")
	requireNoErr(t, err, "ParseRef")
	putVaultSecret(t, ctx, rig.vault, loginRef, pass)
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	planLogin := mustPlanWithHostAuth(t, "node-a", "198.51.100.11", pwAuth, false)
	planAgent := mustPlanWithHostAuth(t, "node-b", "198.51.100.12", agentAuth, false)
	planBatch := mustPlanWithHostAuth(t, "node-c", "198.51.100.13", agentAuth, true)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	priv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}

	// 1. 单机 SFTP ReadFile：登录密码节点 0 弹窗自动通过，Agent 节点按需弹窗 1 次，BatchMode 禁弹窗返回 ErrAuthFailed。
	rDir := mustRemotePath(t, "/etc")
	rPath := mustRemotePath(t, "/etc/app.conf")
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	for _, h := range []string{"198.51.100.11", "198.51.100.12", "198.51.100.13"} {
		requireNoErr(t, rig.dialer.rfsForHost(h).MkdirAll(ctx, rDir, 0o755), "seed /etc dir")
		_, wErr := rig.dialer.rfsForHost(h).WriteFileAtomic(ctx, rPath, wSpec, bytes.NewReader([]byte("cfg-ok")))
		requireNoErr(t, wErr, "seed remote file")
	}
	resA, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: planLogin, NodeID: "node-a", Privilege: priv}, Path: rPath,
	})
	requireNoErr(t, err, "ReadFile(login fallback)")
	if string(resA.Content) != "cfg-ok" || rig.inter.promptCalls.Load() != 0 {
		t.Fatalf("单机登录密码回退异常: content=%q prompts=%d", string(resA.Content), rig.inter.promptCalls.Load())
	}

	resB, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: planAgent, NodeID: "node-b", Privilege: priv}, Path: rPath,
	})
	requireNoErr(t, err, "ReadFile(on-demand prompt)")
	if string(resB.Content) != "cfg-ok" || rig.inter.promptCalls.Load() != 1 {
		t.Fatalf("单机无密码按需弹窗异常: content=%q prompts=%d", string(resB.Content), rig.inter.promptCalls.Load())
	}

	if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: planBatch, NodeID: "node-c", Privilege: priv}, Path: rPath,
	}); !errors.Is(err, ports.ErrAuthFailed) || rig.inter.promptCalls.Load() != 1 {
		t.Fatalf("BatchMode=yes 应禁止弹窗并返回 ErrAuthFailed: err=%v prompts=%d", err, rig.inter.promptCalls.Load())
	}

	// 2. 批量 BatchSCPUpload 混合节点：node-a 自动复用登录密码、node-b 延迟到主协程单次提示重试，双流完整闭合。
	localRel, err := pathalg.ParseLocalRootedDest("up.txt")
	requireNoErr(t, err, "ParseLocalRootedDest")
	mustWriteScopedFile(t, rig.scoped, rig.root, "up.txt", "batch-payload")
	src, err := transfer.NewScopedUploadSource(rig.root, localRel)
	requireNoErr(t, err, "NewScopedUploadSource")
	idA, _ := inventory.ParseNodeID("node-a")
	idB, _ := inventory.ParseNodeID("node-b")
	stA := mustNewOpStream(t, rig.rng)
	stB := mustNewOpStream(t, rig.rng)
	rep, err := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: idA, Plan: planLogin, Privilege: priv},
			{NodeID: idB, Plan: planAgent, Privilege: priv},
		},
		Source: src, RemoteDest: mustRemotePath(t, "/etc/batch.txt"), NodeConcurrency: 2, FailFast: true,
		NodeStreams: map[inventory.NodeID]*events.OperationStream{idA: stA, idB: stB},
	})
	requireNoErr(t, err, "BatchSCPUpload(mixed fallback)")
	if rep.SucceededCount != 2 || rep.FailedCount != 0 || rig.inter.promptCalls.Load() != 2 {
		t.Fatalf("批量上传混合节点异常: rep=%+v prompts=%d", rep, rig.inter.promptCalls.Load())
	}
	assertNodeStreamClosedOnce(t, ctx, "node-a", stA)
	assertNodeStreamClosedOnce(t, ctx, "node-b", stB)

	// 3. RelayRemoteTransfer：src 用登录密码（0 弹窗），仅对 dst 弹 1 次密码框。
	relRes, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: planLogin, SrcNodeID: "node-a", SrcPath: rPath, SrcPrivilege: priv,
		DstPlan: planAgent, DstNodeID: "node-b", DstPath: mustRemotePath(t, "/etc/relayed.conf"), DstPrivilege: priv,
	})
	requireNoErr(t, err, "RelayRemoteTransfer(mixed fallback)")
	if relRes.FilesTransferred != 1 || rig.inter.promptCalls.Load() != 3 {
		t.Fatalf("中继直转应仅对 dst 额外弹窗 1 次: res=%+v prompts=%d", relRes, rig.inter.promptCalls.Load())
	}
}

func assertNodeStreamClosedOnce(t *testing.T, ctx context.Context, label string, st *events.OperationStream) {
	t.Helper()
	assertNodeStreamSingleOutcome(t, ctx, label, st, true, "")
}

type recordingPromptInteraction struct {
	mu            sync.Mutex
	subjects      []string
	secretBySubj  map[string][]byte
	defaultSecret []byte
}

func (*recordingPromptInteraction) CanInteract() bool { return true }
func (*recordingPromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*recordingPromptInteraction) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "")
}
func (*recordingPromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (r *recordingPromptInteraction) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	subj := req.Subject()
	r.mu.Lock()
	r.subjects = append(r.subjects, subj)
	pw := r.defaultSecret
	if bySubj, ok := r.secretBySubj[subj]; ok {
		pw = bySubj
	}
	r.mu.Unlock()
	if fn == nil {
		return ports.ErrNilCallback
	}
	return secret.WithBytes(bytes.Clone(pw), func(box *secret.SecretBox) error { return fn(box) })
}

func (r *recordingPromptInteraction) takeSubjects() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.subjects)
	r.subjects = nil
	return out
}

type perHostPrivRFS struct {
	escByHost   map[string]*sim.SimPrivilegeEscalator
	defaultEsc  *sim.SimPrivilegeEscalator
	panicHost   string
	panicOnCall int64
	hostCalls   sync.Map
}

//xops:syncclosure
func (p *perHostPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	lease, ok := opener.(*pool.Lease)
	if !ok {
		return ports.ErrInvalidArgument
	}
	host := lease.Endpoint().Host().String()
	val, _ := p.hostCalls.LoadOrStore(host, &atomic.Int64{})
	n := val.(*atomic.Int64).Add(1)
	if p.panicHost != "" && host == p.panicHost && n == p.panicOnCall {
		panic("injected-deferred-rfs-panic")
	}
	rfs, err := lease.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	view, isView := rfs.(*nonClosingRFS)
	if !isView {
		return ports.ErrInvalidArgument
	}
	esc := p.defaultEsc
	if hEsc, exists := p.escByHost[host]; exists {
		esc = hEsc
	}
	return sim.NewSimPrivilegedRemoteFS(esc, view.inner).WithPrivilegedRemoteFS(ctx, &noopSessionOpener{}, req, password, func(cbCtx context.Context, scoped ports.RemoteFSPort) error {
		return fn(cbCtx, scoped)
	})
}

func newCustomPrivXfrService(t *testing.T, rig *p2XfrRig, priv ports.PrivilegedRemoteFSPort, inter ports.InteractionPort) *transfer.Service {
	t.Helper()
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clk, Entropy: rig.rng.Fork(), SystemBus: rig.bus,
		ScopedFS: rig.scoped, OperatorReadFS: rig.opRead, PrivilegedRemoteFS: priv,
		Vault: rig.vault, Interaction: inter, DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService(custom priv)")
	return svc
}

// TestTransfer_RelayRemoteTransfer_SrcProbeBeforeDstForcePrompt 验证双端非重叠试探协调：
//  1. src 按需弹窗 + dst 显式 PrivilegePromptForce：严格按 [src, dst] 顺序各弹窗 1 次；
//  2. src 隐式登录密码被拒 + dst 显式 PrivilegePromptForce：严格按 [src, dst] 顺序各弹窗 1 次；
//  3. src 隐式登录密码通过 + dst 显式 PrivilegePromptForce：仅弹 dst 1 次（0 次 src 弹窗）。
func TestTransfer_RelayRemoteTransfer_SrcProbeBeforeDstForcePrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator})
	defer cleanup()

	srcPass, dstPass := []byte("src-sudo-pass"), []byte("dst-sudo-pass")
	srcEsc := sim.NewSimPrivilegeEscalator()
	srcEsc.SetRequiredPassword(srcPass)
	dstEsc := sim.NewSimPrivilegeEscalator()
	dstEsc.SetRequiredPassword(dstPass)
	privPort := &perHostPrivRFS{
		escByHost:  map[string]*sim.SimPrivilegeEscalator{"198.51.100.21": srcEsc, "198.51.100.22": dstEsc},
		defaultEsc: srcEsc,
	}
	rec := &recordingPromptInteraction{
		secretBySubj: map[string][]byte{"node-src": srcPass, "node-dst": dstPass},
	}
	svc := newCustomPrivXfrService(t, rig, privPort, rec)

	goodRef, _ := secret.ParseRef("vault/src-good-login")
	badRef, _ := secret.ParseRef("vault/src-bad-login")
	putVaultSecret(t, ctx, rig.vault, goodRef, srcPass)
	putVaultSecret(t, ctx, rig.vault, badRef, []byte("wrong-login-pass"))

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	badPwAuth, _ := inventory.NewAuthPassword(badRef)
	goodPwAuth, _ := inventory.NewAuthPassword(goodRef)

	srcAgentPlan := mustPlanWithHostAuth(t, "node-src", "198.51.100.21", agentAuth, false)
	srcBadLoginPlan := mustPlanWithHostAuth(t, "node-src", "198.51.100.21", badPwAuth, false)
	srcGoodLoginPlan := mustPlanWithHostAuth(t, "node-src", "198.51.100.21", goodPwAuth, false)
	dstPlan := mustPlanWithHostAuth(t, "node-dst", "198.51.100.22", agentAuth, false)

	mustWriteRemote(t, rig.dialer.rfsForHost("198.51.100.21"), "/etc/src.conf", []byte("relay-ok"))
	requireNoErr(t, rig.dialer.rfsForHost("198.51.100.22").MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll dst")

	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	srcPriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}
	dstForcePriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}

	cases := []struct {
		name    string
		srcPlan plan.SealedConnectionPlan
		dstPath string
		wantSeq []string
	}{
		{name: "src_ondemand_dst_force", srcPlan: srcAgentPlan, dstPath: "/etc/out1.conf", wantSeq: []string{"node-src", "node-dst"}},
		{name: "src_bad_login_dst_force", srcPlan: srcBadLoginPlan, dstPath: "/etc/out2.conf", wantSeq: []string{"node-src", "node-dst"}},
		{name: "src_good_login_dst_force", srcPlan: srcGoodLoginPlan, dstPath: "/etc/out3.conf", wantSeq: []string{"node-dst"}},
	}
	for _, tc := range cases {
		res, err := svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
			SrcPlan: tc.srcPlan, SrcNodeID: "node-src", SrcPath: mustRemotePath(t, "/etc/src.conf"), SrcPrivilege: srcPriv,
			DstPlan: dstPlan, DstNodeID: "node-dst", DstPath: mustRemotePath(t, tc.dstPath), DstPrivilege: dstForcePriv,
		})
		requireNoErr(t, err, tc.name)
		if res.FilesTransferred != 1 {
			t.Fatalf("%s 期望传输 1 文件，实际=%+v", tc.name, res)
		}
		if got := rec.takeSubjects(); !slices.Equal(got, tc.wantSeq) {
			t.Fatalf("%s 弹窗顺序失配: got=%v want=%v", tc.name, got, tc.wantSeq)
		}
		verifyRemoteBytes(t, rig.dialer.rfsForHost("198.51.100.22"), mustRemotePath(t, tc.dstPath), []byte("relay-ok"))
	}
}

// TestTransfer_PrivilegePromptMode_DenyValidationAndBinding 验证 PrivilegePromptMode 语义与护栏：
//  1. ReadFile 在 PrivilegePromptDeny 下遇到错误登录密码或锁定凭据库均 0 弹窗返回精准错误；
//  2. 非提权请求携带 PrivilegePromptDeny 允许无副作用通过（保障 sftpshell 非提权场景）；
//  3. 非法提权组合（零值 Policy、无策略+子字段/Force、None策略+Force、PasswordRef+Force、NonInteractive+Force）
//     及非法文本枚举严格拒载（越界整数枚举已由 portval //xops:opaque 编译期封死并于 portval 包内覆盖）；
//  4. OperationBinding.Parameters 统一绑定 "privilege_prompt_mode"（"auto"/"force"/"deny"）。
func TestTransfer_PrivilegePromptMode_DenyValidationAndBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: []byte("real-sudo")})
	defer cleanup()

	badRef, _ := secret.ParseRef("vault/wrong-login")
	putVaultSecret(t, ctx, rig.vault, badRef, []byte("wrong-pass"))
	badAuth, _ := inventory.NewAuthPassword(badRef)
	pl := mustPlanWithHostAuth(t, "node-deny", "198.51.100.31", badAuth, false)
	rPath := mustRemotePath(t, "/etc/deny.conf")
	mustWriteRemote(t, rig.dialer.rfsForHost("198.51.100.31"), "/etc/deny.conf", []byte("secret"))

	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	sudoNoPass := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	denyPriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptDeny}

	// (a) 错误登录密码 + PrivilegePromptDeny -> ErrAuthFailed 且 0 弹窗。
	if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "node-deny", Privilege: denyPriv}, Path: rPath,
	}); !errors.Is(err, ports.ErrAuthFailed) || rig.inter.promptCalls.Load() != 0 {
		t.Fatalf("PrivilegePromptDeny 遇错误登录密码应 0 弹窗返回 ErrAuthFailed: err=%v prompts=%d", err, rig.inter.promptCalls.Load())
	}

	// (b) 凭据库锁定 + PrivilegePromptDeny -> ErrVaultLocked 且 0 弹窗。
	requireNoErr(t, rig.vault.Lock(ctx), "Lock vault")
	if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "node-deny", Privilege: denyPriv}, Path: rPath,
	}); !errors.Is(err, ports.ErrVaultLocked) || rig.inter.promptCalls.Load() != 0 {
		t.Fatalf("PrivilegePromptDeny 遇锁库应 0 弹窗返回 ErrVaultLocked: err=%v prompts=%d", err, rig.inter.promptCalls.Load())
	}

	// (c) 无提权策略 + PrivilegePromptDeny 安全放行（sftpshell 非提权场景）。
	resPlain, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "node-deny", Privilege: transfer.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}},
		Path:     rPath,
	})
	requireNoErr(t, err, "ReadFile non-privileged with Deny")
	if string(resPlain.Content) != "secret" || rig.inter.promptCalls.Load() != 0 {
		t.Fatalf("无提权策略携带 Deny 应无副作用通过: content=%q prompts=%d", string(resPlain.Content), rig.inter.promptCalls.Load())
	}

	// (d) 非法组合与非法文本枚举严格拒载（越界整数枚举由 //xops:opaque 在包外编译期封死）。
	if _, err := ports.ParsePrivilegePromptMode("invalid"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("ParsePrivilegePromptMode(invalid) 期望 ErrInvalidArgument，实际=%v", err)
	}
	var zeroPol inventory.PrivilegePolicy
	nonePol := mustSudoPrivPolicy(t, inventory.PrivilegePolicyNone, false)
	badOpts := []transfer.PrivilegeOptions{
		{Policy: algebraic.Some(zeroPol)},
		{PasswordRef: algebraic.Some(badRef)},
		{PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(nonePol), PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(badRef), PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(sudoNoPass), PromptMode: ports.PrivilegePromptForce},
	}
	for i, opt := range badOpts {
		if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
			CallBase: transfer.CallBase{Plan: pl, NodeID: "node-deny", Privilege: opt}, Path: rPath,
		}); !errors.Is(err, transfer.ErrInvalidRequest) {
			t.Fatalf("badOpts[%d] 期望 ErrInvalidRequest，实际=%v", i, err)
		}
	}

	// (e) strict_agent 审批信封统一绑定 "privilege_prompt_mode"。
	strictRig, cleanupStrict := newP2XfrRig(t, p2XfrRigOpts{
		profile: gate.PolicyProfileStrictAgent, thresh: security.RiskDangerous, sudoPass: []byte("real-sudo"),
	})
	defer cleanupStrict()
	mustWriteRemote(t, strictRig.dialer.rfsForHost("198.51.100.31"), "/etc/deny.conf", []byte("secret"))
	_, chErr := strictRig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{
			Plan: pl, NodeID: "node-deny",
			Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
		},
		Path: rPath,
	})
	var challenge *gate.ApprovalChallengeError
	if !errors.As(chErr, &challenge) {
		t.Fatalf("期望 *gate.ApprovalChallengeError，实际=%v", chErr)
	}
	params := challenge.Envelope().Binding().Parameters()
	if got := params["privilege_prompt_mode"]; got != "force" {
		t.Fatalf("期望绑定 privilege_prompt_mode=force，实际=%q params=%v", got, params)
	}
	if _, legacy := params["privilege_prompt_password"]; legacy {
		t.Fatalf("不得残留旧键 privilege_prompt_password: %v", params)
	}
}

// TestTransfer_BatchSCPUpload_DeferredRetryPanicClosesStreams 验证批量 SCP 延迟重试阶段发生 panic 时，
// batchSCPStreamGuard 的 defer 守卫确保所有未完成节点事件流均发射失败态 OperationCompletedEvent 并确定性闭合。
func TestTransfer_BatchSCPUpload_DeferredRetryPanicClosesStreams(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("batch-panic-pass")
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()

	esc := sim.NewSimPrivilegeEscalator()
	esc.SetRequiredPassword(pass)
	privPort := &perHostPrivRFS{
		defaultEsc:  esc,
		panicHost:   "198.51.100.41",
		panicOnCall: 2, // 第 1 次为并发阶段探测，第 2 次为主协程延迟重试触发 panic
	}
	rec := &recordingPromptInteraction{defaultSecret: pass}
	svc := newCustomPrivXfrService(t, rig, privPort, rec)

	mustWriteScopedFile(t, rig.scoped, rig.root, "panic.txt", "payload")
	src, err := transfer.NewScopedUploadSource(rig.root, mustLocalDest(t, "panic.txt"))
	requireNoErr(t, err, "NewScopedUploadSource")
	for _, h := range []string{"198.51.100.41", "198.51.100.42"} {
		requireNoErr(t, rig.dialer.rfsForHost(h).MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll")
	}

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id1, _ := inventory.ParseNodeID("node-p1")
	id2, _ := inventory.ParseNodeID("node-p2")
	st1 := mustNewOpStream(t, rig.rng)
	st2 := mustNewOpStream(t, rig.rng)
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	priv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}

	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: []transfer.BatchSCPTarget{
				{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-p1", "198.51.100.41", agentAuth, false), Privilege: priv},
				{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-p2", "198.51.100.42", agentAuth, false), Privilege: priv},
			},
			Source: src, RemoteDest: mustRemotePath(t, "/etc/panic.txt"), NodeConcurrency: 2,
			NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2},
		})
	}()
	if !panicked {
		t.Fatal("期望延迟重试阶段注入的 panic 向上传播")
	}
	assertStreamFailedCompletedAndClosed(t, ctx, "node-p1", st1)
	assertStreamFailedCompletedAndClosed(t, ctx, "node-p2", st2)
}

func assertStreamFailedCompletedAndClosed(t *testing.T, ctx context.Context, label string, st *events.OperationStream) {
	t.Helper()
	assertNodeStreamSingleOutcome(t, ctx, label, st, false, "operation_panicked")
}
