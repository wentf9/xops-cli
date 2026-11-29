package tck

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// CanonicalResolverFixture 描述 CanonicalResolverPort（ADR-019 E1）契约测试夹具。
type CanonicalResolverFixture struct {
	NewResolver   func(t *testing.T) ports.CanonicalResolverPort
	KnownHost     string
	CNAMEAlias    string
	ExpectedCNAME string
	UnknownHost   string
}

// DiagnosticSinkFixture 描述 DiagnosticSink（ADR-019 C3）契约测试夹具。
type DiagnosticSinkFixture struct {
	NewSink func(t *testing.T) (ports.DiagnosticSink, func() []ports.DiagnosticRecord)
}

// RunCanonicalResolverSuite 验证 CanonicalResolverPort 的参数守卫、主机解析、CNAME 查询与未知主机拒绝契约。
func RunCanonicalResolverSuite(t *testing.T, fx CanonicalResolverFixture) {
	t.Helper()
	requireTrue(t, fx.NewResolver != nil && fx.KnownHost != "", "CanonicalResolverFixture 缺少必需字段")
	t.Run("ValidationHostAndCNAME", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		res := fx.NewResolver(t)
		var nilCtx context.Context
		_, err := res.LookupHost(nilCtx, fx.KnownHost)
		requireErrIs(t, err, ports.ErrNilContext, "LookupHost(nil ctx)")
		_, err = res.LookupCNAME(nilCtx, fx.KnownHost)
		requireErrIs(t, err, ports.ErrNilContext, "LookupCNAME(nil ctx)")
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = res.LookupHost(canceled, fx.KnownHost)
		requireErrIs(t, err, context.Canceled, "LookupHost(canceled)")
		_, err = res.LookupHost(ctx, "")
		requireErr(t, err, "LookupHost(empty)")
		_, err = res.LookupCNAME(ctx, "bad host")
		requireErr(t, err, "LookupCNAME(whitespace)")
		addrs, err := res.LookupHost(ctx, fx.KnownHost)
		requireNoErr(t, err, "LookupHost(known)")
		requireTrue(t, len(addrs) > 0, "LookupHost(known) 须返回至少 1 个地址")
		if fx.CNAMEAlias != "" {
			cname, cErr := res.LookupCNAME(ctx, fx.CNAMEAlias)
			requireNoErr(t, cErr, "LookupCNAME(alias)")
			requireTrue(t, cname != "" && !strings.HasSuffix(cname, "."), "LookupCNAME(alias) 须返回非空且不含末尾 DNS 根点 '.' 的规范名")
			if fx.ExpectedCNAME != "" {
				requireTrue(t, cname == fx.ExpectedCNAME, "LookupCNAME 返回目标与夹具预期不符")
			}
		}
		if fx.UnknownHost != "" {
			_, uErr := res.LookupHost(ctx, fx.UnknownHost)
			requireErr(t, uErr, "LookupHost(unknown) 必须返回错误")
		}
	})
}

// RunDiagnosticSinkSuite 验证 DiagnosticSink 对零值/无效记录的安全静默、正常记录交付与并发写入无泄漏契约。
func RunDiagnosticSinkSuite(t *testing.T, fx DiagnosticSinkFixture) {
	t.Helper()
	requireTrue(t, fx.NewSink != nil, "DiagnosticSinkFixture.NewSink 不能为 nil")
	t.Run("ValidationAndConcurrentEmit", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		sink, observe := fx.NewSink(t)
		var nilCtx context.Context
		var zeroRec ports.DiagnosticRecord
		r1, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 1, Scope: "dial", HostLabel: "web-01", Message: "dialing endpoint"})
		requireNoErr(t, err, "NewDiagnosticRecord(1)")
		r2, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 3, Scope: "auth", Message: "trying publickey"})
		requireNoErr(t, err, "NewDiagnosticRecord(3)")
		sink.Emit(nilCtx, r1)
		sink.Emit(ctx, zeroRec)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		sink.Emit(canceled, r1)
		sink.Emit(ctx, r1)
		sink.Emit(ctx, r2)
		if observe != nil {
			got := observe()
			requireTrue(t, len(got) >= 2 && got[0].Equal(r1) && got[1].Equal(r2), "DiagnosticSink 须保序接收有效诊断并忽略无效输入")
		}
		err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			for range 4 {
				if gErr := n.Go(func(c context.Context) error {
					sink.Emit(c, r1)
					return nil
				}); gErr != nil {
					return gErr
				}
			}
			return nil
		})
		requireNoErr(t, err, "DiagnosticSink 并发 Emit")
	})
}

func verifyCanonicalOpenSSHExtension(t *testing.T, src ports.OpenSSHConfigSource, fx OpenSSHConfigFixture) {
	t.Helper()
	var nilCtx context.Context
	_, err := ports.ResolveTier4WithOptions(nilCtx, src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{})
	requireErrIs(t, err, ports.ErrNilContext, "ResolveTier4WithOptions(nil ctx)")
	_, err = ports.ResolveTier4WithOptions(context.Background(), nil, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{})
	requireErrIs(t, err, ports.ErrInvalidArgument, "ResolveTier4WithOptions(nil src)")
	l1, err := ports.ResolveTier4WithOptions(context.Background(), src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{CanonicalPass: false})
	requireNoErr(t, err, "ResolveTier4WithOptions(pass1)")
	requireNoErr(t, l1.Validate(), "ResolveTier4WithOptions(pass1).Validate")
	l2, err := ports.ResolveTier4WithOptions(context.Background(), src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{CanonicalPass: true})
	requireNoErr(t, err, "ResolveTier4WithOptions(pass2)")
	requireNoErr(t, l2.Validate(), "ResolveTier4WithOptions(pass2).Validate")
}

func verifyInteractionAskpassContract(t *testing.T, fx InteractionFixture, expectedSecret string) {
	t.Helper()
	t.Run("SecretPromptCapableAndAllowAskpass", func(t *testing.T) {
		ctx := context.Background()
		requireTrue(t, !ports.CanPromptSecret(nil), "CanPromptSecret(nil) 必须失败关闭返回 false")
		ui := fx.NewInteraction(t)
		requireTrue(t, ports.CanPromptSecret(ui), "可交互夹具 CanPromptSecret 必须为 true")
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH passphrase:", AllowAskpass: true})
		requireNoErr(t, err, "NewSecretPromptRequest(allow_askpass)")
		requireTrue(t, sReq.AllowAskpass(), "AllowAskpass 访问器应为 true")
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust host key?", Risk: security.RiskModerate, AllowAskpass: true})
		requireNoErr(t, err, "NewConfirmRequest(allow_askpass)")
		requireTrue(t, cReq.AllowAskpass(), "Confirm AllowAskpass 访问器应为 true")
		v, err := ui.Confirm(ctx, cReq)
		requireNoErr(t, err, "Confirm(allow_askpass)")
		requireTrue(t, v.IsValid(), "Confirm(allow_askpass) 须返回有效 Verdict")
		if fx.NewHeadlessAskpassInteraction != nil {
			verifyHeadlessAskpassIsolation(t, fx.NewHeadlessAskpassInteraction(t), expectedSecret)
		}
	})
}

func verifyHeadlessAskpassIsolation(t *testing.T, ui ports.InteractionPort, expectedSecret string) {
	t.Helper()
	ctx := context.Background()
	requireTrue(t, !ui.CanInteract(), "无 TTY askpass 夹具 CanInteract() 必须严格为 false")
	requireTrue(t, ports.CanPromptSecret(ui), "无 TTY askpass 夹具 CanPromptSecret() 必须为 true")
	sNoAsk, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Vault passphrase:"})
	requireNoErr(t, err, "NewSecretPromptRequest(default)")
	requireTrue(t, !sNoAsk.AllowAskpass(), "默认 AllowAskpass 必须失败关闭为 false")
	requireErrIs(t, ui.PromptSecret(ctx, sNoAsk, func(*secret.SecretBox) error { return nil }), ports.ErrInteractionUnavailable, "Vault 解锁(AllowAskpass=false) 绝不可走 askpass")
	cNoAsk, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Start ControlMaster?", Risk: security.RiskModerate})
	requireNoErr(t, err, "NewConfirmRequest(default)")
	_, err = ui.Confirm(ctx, cNoAsk)
	requireErrIs(t, err, ports.ErrInteractionUnavailable, "默认 Confirm(AllowAskpass=false) 绝不可走 askpass")
	env := MustApprovalEnvelope(t, NewDeterministicEntropy(79))
	_, err = ui.PromptApproval(ctx, env)
	requireErrIs(t, err, ports.ErrInteractionUnavailable, "PromptApproval 绝不可走 askpass")
	sAsk, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH password:", AllowAskpass: true})
	requireNoErr(t, err, "NewSecretPromptRequest(allow_askpass)")
	var matched bool
	err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
		return ui.PromptSecret(ctx, sAsk, func(got *secret.SecretBox) error {
			matched = got.IsValid() && got.Equal(expected)
			return nil
		})
	})
	requireNoErr(t, err, "PromptSecret(allow_askpass)")
	requireTrue(t, matched, "askpass PromptSecret 借出 SecretBox 须匹配预期值")
	cAsk, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust host?", Risk: security.RiskModerate, AllowAskpass: true})
	requireNoErr(t, err, "NewConfirmRequest(allow_askpass)")
	v, err := ui.Confirm(ctx, cAsk)
	requireNoErr(t, err, "Confirm(allow_askpass)")
	requireTrue(t, v.IsValid(), "askpass Confirm 须返回有效 Verdict")
}

func verifyTerminalOptionalExtensions(t *testing.T, term ports.TerminalPort) {
	t.Helper()
	prov, ok := term.(ports.NativeTTYFDProvider)
	if !ok {
		return
	}
	var nilCtx context.Context
	requireErrIs(t, prov.WithNativeTTYFiles(nilCtx, func(_, _, _ *ports.NativeTTYFile) error { return nil }), ports.ErrNilContext, "WithNativeTTYFiles(nil ctx)")
	requireErrIs(t, prov.WithNativeTTYFiles(context.Background(), nil), ports.ErrNilCallback, "WithNativeTTYFiles(nil fn)")
	var sawStdInOutNonNil bool
	err := prov.WithNativeTTYFiles(context.Background(), func(stdin, stdout, _ *ports.NativeTTYFile) error {
		// 按 NativeTTYFDProvider 契约：stdin 与 stdout 恒非 nil；stderr 在 2 句柄终端或重定向至非 TTY 时允许为 nil。
		sawStdInOutNonNil = stdin != nil && stdout != nil
		return nil
	})
	if !errors.Is(err, ports.ErrUnsupported) {
		requireNoErr(t, err, "WithNativeTTYFiles")
		requireTrue(t, sawStdInOutNonNil, "WithNativeTTYFiles 回调不得传入 nil 的 stdin 或 stdout")
	}
}

func verifySubsystemAndActiveChannels(t *testing.T, ctx context.Context, conn ports.TransportConn) {
	t.Helper()
	sess, err := conn.OpenSession(ctx)
	requireNoErr(t, err, "OpenSession(subsystem)")
	if subSess, ok := sess.(ports.SubsystemRemoteSession); ok {
		var nilCtx context.Context
		var zeroAgent inventory.AgentSpec
		ag, aErr := inventory.ParseAgentSpec("$SSH_AUTH_SOCK")
		requireNoErr(t, aErr, "ParseAgentSpec")
		requireErrIs(t, subSess.StartSubsystem(nilCtx, "sftp", ports.ExecStreams{}), ports.ErrNilContext, "StartSubsystem(nil ctx)")
		requireErr(t, subSess.StartSubsystem(ctx, "", ports.ExecStreams{}), "StartSubsystem(empty)")
		requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: algebraic.Some(zeroAgent)}), "StartSubsystem(zero agent)")
		requireNoErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: algebraic.Some(ag)}), "StartSubsystem(sftp)")
		requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "重复 StartSubsystem 必须拒绝")
		requireErr(t, sess.StartShell(ctx, ports.ExecStreams{}), "StartSubsystem 后 StartShell 必须拒绝")
		_, pErr := sess.StdinPipe()
		requireErr(t, pErr, "StartSubsystem 后 StdinPipe 必须拒绝")
		out, wErr := sess.Wait(ctx)
		requireNoErr(t, wErr, "StartSubsystem.Wait")
		requireTrue(t, out != nil && out.IsValid(), "StartSubsystem Wait Outcome 必须有效")
		verifySubsystemPipeMutualExclusion(t, ctx, conn)
	}
	if _, ok := conn.(ports.ActiveChannelSnapshotProvider); ok {
		var nilCtx context.Context
		_, qErr := ports.QueryConnActiveChannels(nilCtx, conn)
		requireErrIs(t, qErr, ports.ErrNilContext, "QueryConnActiveChannels(nil ctx)")
		snap, qErr := ports.QueryConnActiveChannels(ctx, conn)
		requireNoErr(t, qErr, "QueryConnActiveChannels")
		requireTrue(t, snap.IsValid(), "ActiveChannelSnapshot 必须有效")
	}
	requireNoErr(t, sess.Close(), "OpenSession(subsystem).Close")
}

// verifySubsystemPipeMutualExclusion 验证 SubsystemRemoteSession 与 Stdin/Stdout/Stderr 管道互斥、
// 管道模式启动成功、二次启动拒绝及启动后获取管道拒绝契约。
func verifySubsystemPipeMutualExclusion(t *testing.T, ctx context.Context, conn ports.TransportConn) {
	t.Helper()
	pipeSess, err := conn.OpenSession(ctx)
	requireNoErr(t, err, "OpenSession(subsystem-pipes)")
	subSess, ok := pipeSess.(ports.SubsystemRemoteSession)
	requireTrue(t, ok, "OpenSession 返回会话须一致实现 SubsystemRemoteSession")
	stdinW, err := pipeSess.StdinPipe()
	requireNoErr(t, err, "Subsystem.StdinPipe")
	_, err = pipeSess.StdoutPipe()
	requireNoErr(t, err, "Subsystem.StdoutPipe")
	_, err = pipeSess.StderrPipe()
	requireNoErr(t, err, "Subsystem.StderrPipe")
	var clash bytes.Buffer
	requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stdin: strings.NewReader("x")}), "StdinPipe 与 StartSubsystem ExecStreams.Stdin 互斥")
	requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stdout: &clash}), "StdoutPipe 与 StartSubsystem ExecStreams.Stdout 互斥")
	requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stderr: &clash}), "StderrPipe 与 StartSubsystem ExecStreams.Stderr 互斥")
	requireNoErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "StartSubsystem(pipes)")
	requireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "管道模式下重复 StartSubsystem 必须拒绝")
	_, err = pipeSess.StdoutPipe()
	requireErr(t, err, "StartSubsystem 后 StdoutPipe 必须拒绝")
	requireNoErr(t, stdinW.Close(), "Subsystem.StdinPipe.Close")
	requireNoErr(t, pipeSess.Close(), "OpenSession(subsystem-pipes).Close")
}

func verifyMuxOptionalExtensions(t *testing.T, ctx context.Context, mux ports.MuxSocketPort, sockPath pathalg.LocalSourcePath, _ plan.HopDigest, _ netaddr.Endpoint) {
	t.Helper()
	fwd, err := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.1:80")
	requireNoErr(t, err, "NewForwardSpec")
	for _, act := range []ports.MuxControlAction{ports.MuxActionConnInfo, ports.MuxActionChannels} {
		req, rErr := ports.NewMuxControlRequest(act, sockPath, algebraic.None[ports.ForwardSpec]())
		requireNoErr(t, rErr, "NewMuxControlRequest("+act.String()+")")
		requireTrue(t, req.IsValid() && req.Action() == act, "MuxControlRequest 动作须匹配")
		_, badErr := ports.NewMuxControlRequest(act, sockPath, algebraic.Some(fwd))
		requireErr(t, badErr, act.String()+" 携带 ForwardSpec 必须拒绝")
	}
	var nilCtx context.Context
	var zeroPath pathalg.LocalSourcePath
	_, err = ports.QueryMuxConnInfo(nilCtx, mux, sockPath)
	requireErrIs(t, err, ports.ErrNilContext, "QueryMuxConnInfo(nil ctx)")
	_, err = ports.QueryMuxConnInfo(ctx, nil, sockPath)
	requireErrIs(t, err, ports.ErrInvalidArgument, "QueryMuxConnInfo(nil mux)")
	_, err = ports.QueryMuxChannels(nilCtx, mux, sockPath)
	requireErrIs(t, err, ports.ErrNilContext, "QueryMuxChannels(nil ctx)")
	_, err = ports.QueryMuxChannels(ctx, nil, sockPath)
	requireErrIs(t, err, ports.ErrInvalidArgument, "QueryMuxChannels(nil mux)")
	if _, ok := mux.(ports.MuxInspectPort); ok {
		_, err = ports.QueryMuxConnInfo(ctx, mux, zeroPath)
		requireErr(t, err, "QueryMuxConnInfo(zero path)")
		_, err = ports.QueryMuxChannels(ctx, mux, zeroPath)
		requireErr(t, err, "QueryMuxChannels(zero path)")
		if info, iErr := ports.QueryMuxConnInfo(ctx, mux, sockPath); !errors.Is(iErr, ports.ErrUnsupported) {
			requireNoErr(t, iErr, "QueryMuxConnInfo(existing)")
			requireTrue(t, info.IsValid(), "MuxConnInfo 必须有效")
		}
		if ch, cErr := ports.QueryMuxChannels(ctx, mux, sockPath); !errors.Is(cErr, ports.ErrUnsupported) {
			requireNoErr(t, cErr, "QueryMuxChannels(existing)")
			requireTrue(t, ch.IsValid(), "ActiveChannelSnapshot 必须有效")
		}
	}
}
