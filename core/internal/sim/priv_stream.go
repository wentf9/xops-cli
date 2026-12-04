package sim

import (
	"context"
	"crypto/subtle"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.PrivilegedStreamPort   = (*SimPrivilegeEscalator)(nil)
	_ ports.PrivilegedRemoteFSPort = (*SimPrivilegedRemoteFS)(nil)
)

// WithPrivilegedStream 实现 ports.PrivilegedStreamPort（仅方法级 //xops:syncclosure + 参数级 //xops:borrowed），
// 校验提权流请求与借用口令后向回调交付可吊销流句柄，退出后通过 atomic.Bool 强制失效并返回 ErrHandleExpired。
//
//xops:syncclosure
func (p *SimPrivilegeEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	passValid := password == nil || password.IsValid()
	if err := p.checkFn(ctx, fn != nil, "priv.stream", opener != nil, req.IsValid(), passValid); err != nil {
		return nil, err
	}
	if err := validateSimPrivStreamMode(req, streams); err != nil {
		return nil, err
	}
	customOut, err := p.verifyStreamPassword(req, password)
	if err != nil {
		return nil, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	out := customOut
	if out == nil || !out.IsValid() {
		defaultOut, oErr := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		if oErr != nil {
			return nil, oErr
		}
		out = defaultOut
	}
	handle := simports.NewRevokedPrivStreamHandle(out)
	defer handle.Revoke()
	if cbErr := fn(ctx, handle); cbErr != nil {
		return nil, cbErr
	}
	return out, nil
}

func validateSimPrivStreamMode(req ports.PrivilegeStreamRequest, streams ports.ExecStreams) error {
	switch req.Mode() {
	case ports.PrivilegeStreamModeInteractiveShell:
		if streams.PTY.IsNone() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYRequired)
		}
	case ports.PrivilegeStreamModeCommand:
		if streams.PTY.IsNone() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYRequired)
		}
		if req.Command().IsNone() {
			return ports.ErrInvalidArgument
		}
	case ports.PrivilegeStreamModeSFTPServer:
		if streams.PTY.IsSome() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYForbidden)
		}
		if req.Method() == ports.PrivilegeMethodSu || (req.Method() == ports.PrivilegeMethodDoas && !req.NonInteractive()) {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
		}
	default:
		return ports.ErrInvalidArgument
	}
	return nil
}

func (p *SimPrivilegeEscalator) verifyStreamPassword(
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (execution.ExecutionOutcome, error) {
	var needPass bool
	var wantHash [32]byte
	var customOut execution.ExecutionOutcome
	p.withLock(func() {
		needPass, wantHash, customOut = p.requirePass, p.passHash, p.outcome
		p.lastPromptPattern = req.PromptPattern()
	})
	if !needPass {
		return customOut, nil
	}
	if req.NonInteractive() || password == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	gotHash, err := hashSecretBox(password)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(wantHash[:], gotHash[:]) != 1 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	return customOut, nil
}

// SimPrivilegedRemoteFS 实现 ports.PrivilegedRemoteFSPort，经由提权流握手校验后向作用域回调借出可吊销 SimRemoteFS。
//
//xops:opaque
//xops:failclosed
type SimPrivilegedRemoteFS struct {
	simBase
	esc ports.PrivilegedStreamPort
	rfs *SimRemoteFS
}

// NewSimPrivilegedRemoteFS 构造绑定提权流端口与远端文件系统仿真器的 PrivilegedRemoteFSPort 实现。
func NewSimPrivilegedRemoteFS(esc ports.PrivilegedStreamPort, rfs *SimRemoteFS) *SimPrivilegedRemoteFS {
	if esc == nil {
		esc = NewSimPrivilegeEscalator()
	}
	if rfs == nil {
		rfs = NewSimRemoteFS(nil)
	}
	return &SimPrivilegedRemoteFS{simBase: newSimBase(nil), esc: esc, rfs: rfs}
}

// WithPrivilegedRemoteFS 实现 ports.PrivilegedRemoteFSPort（仅方法级 //xops:syncclosure + 参数级 //xops:borrowed），
// 校验 SFTPServer 模式并完成提权握手后，向回调交付退出即吊销的 RemoteFSPort 视图。
//
//xops:syncclosure
func (p *SimPrivilegedRemoteFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	passValid := password == nil || password.IsValid()
	modeOK := req.IsValid() && req.Mode() == ports.PrivilegeStreamModeSFTPServer
	if err := p.checkFn(ctx, fn != nil, "priv.remotefs", opener != nil, modeOK, passValid); err != nil {
		return err
	}
	_, err := p.esc.WithPrivilegedStream(ctx, opener, req, password, ports.ExecStreams{}, func(cbCtx context.Context, _ ports.PrivilegedStreamHandle) error {
		scoped := simports.NewRevokedRemoteFS(p.rfs)
		defer scoped.Revoke()
		return fn(cbCtx, scoped)
	})
	return err
}
