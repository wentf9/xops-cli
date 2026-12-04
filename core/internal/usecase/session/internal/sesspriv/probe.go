package sesspriv

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProbePrivilegeOuterDialect 经 ShellProbePort 探测并校验远端提权外层登录壳方言，对非 Unix 受支持方言失败关闭。
func ProbePrivilegeOuterDialect(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
) (execution.LaunchDialect, error) {
	raw, err := shellProbe.ProbeShell(ctx, opener)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := sessplan.NormalizeShellProbeResult(raw)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := ValidatePrivilegeOuterDialect(norm.Dialect()); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

// ProbeAutoPrivilegeOnLease 在已获取的会话打开器（池租约或复用连接）上执行 method=auto 远端提权工具探针（优先级 sudo > doas > su）。
func ProbeAutoPrivilegeOnLease(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	hintDialect execution.LaunchDialect,
) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect := hintDialect
	if dialect == execution.DialectUnknown && shellProbe != nil {
		probed, err := ProbePrivilegeOuterDialect(ctx, shellProbe, opener)
		if err != nil {
			return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
		}
		dialect = probed
	}
	probePlan, err := BuildPrivilegeAutoProbePlan(dialect)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	defer func() { _ = sess.Close() }()
	outBuf := NewBoundedBuffer(MaxAutoPrivilegeProbeBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outBuf, Stderr: io.Discard}); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, err := ParsePrivilegeAutoProbeOutput(outBuf.String())
	return method, dialect, err
}

// MaterializePrivilegeRequest 在已建立会话打开器上将静态提权请求或 method=auto 策略实例化为具体三态 ports.PrivilegeRequest。
func MaterializePrivilegeRequest(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	resolved ResolvedPrivilegePlan,
) (ports.PrivilegeRequest, error) {
	if err := ValidatePrivilegeOuterDialect(resolved.Command.Profile().Dialect()); err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	if priv, ok := resolved.Concrete.Get(); ok {
		return materializeStaticPrivilegeRequest(ctx, shellProbe, opener, resolved.Command, priv)
	}
	method, probedDialect, err := ProbeAutoPrivilegeOnLease(ctx, shellProbe, opener, resolved.Command.Profile().Dialect())
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	cmd, err := ReprojectPrivilegeOuterDialect(resolved.Command, probedDialect)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: cmd, TargetUser: resolved.TargetUser,
		NonInteractive: resolved.NonInteractive, Timeout: resolved.Timeout,
	})
}

func materializeStaticPrivilegeRequest(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	cmd execution.CommandPlan,
	priv ports.PrivilegeRequest,
) (ports.PrivilegeRequest, error) {
	if cmd.Profile().Dialect() != execution.DialectUnknown || shellProbe == nil {
		return priv, nil
	}
	probedDialect, err := ProbePrivilegeOuterDialect(ctx, shellProbe, opener)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	reproj, err := ReprojectPrivilegeOuterDialect(cmd, probedDialect)
	if err != nil {
		return sessplan.ZeroVal[ports.PrivilegeRequest](), err
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: priv.Method(), Command: reproj, TargetUser: priv.TargetUser(),
		NonInteractive: priv.NonInteractive(), Timeout: priv.Timeout(), PromptPattern: priv.PromptPattern(),
	})
}

// BuildCommandStreamRequest 将具体三态 ports.PrivilegeRequest 投影为 Raw-TTY 单命令模式 ports.PrivilegeStreamRequest。
func BuildCommandStreamRequest(privReq ports.PrivilegeRequest) (ports.PrivilegeStreamRequest, error) {
	return ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         privReq.Method(),
		Mode:           ports.PrivilegeStreamModeCommand,
		TargetUser:     privReq.TargetUser(),
		NonInteractive: privReq.NonInteractive(),
		Timeout:        privReq.Timeout(),
		PromptPattern:  privReq.PromptPattern(),
		Command:        algebraic.Some(privReq.Command()),
		OuterDialect:   privReq.Command().Profile().Dialect(),
	})
}
