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
	_ ports.PrivilegedStreamPort        = (*SimPrivilegeEscalator)(nil)
	_ ports.PrivilegedRemoteFSPort      = (*SimPrivilegedRemoteFS)(nil)
	_ ports.PrivilegedRemoteFSReadyPort = (*SimPrivilegedRemoteFS)(nil)
)

func (p *SimPrivilegeEscalator) OpenPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	passValid := password == nil || password.IsValid()
	if err := p.check(ctx, "priv.stream.open", opener != nil, req.IsValid(), passValid); err != nil {
		return nil, err
	}
	if err := validateSimPrivStreamMode(req, streams); err != nil {
		return nil, err
	}
	customOut, secretSubmitted, err := p.verifyStreamPassword(req, password)
	if err != nil {
		return nil, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	out := customOut
	if out == nil || !out.IsValid() {
		defaultOut, oErr := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		if oErr != nil {
			_ = sess.Close()
			return nil, oErr
		}
		out = defaultOut
	}
	if streams.OnPrivilegeReady != nil {
		streams.OnPrivilegeReady(secretSubmitted)
	}
	return simports.NewOwnedPrivStreamHandle(out, sess.Close), nil
}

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
	owned, err := p.OpenPrivilegedStream(ctx, opener, req, password, streams)
	if err != nil {
		return nil, err
	}
	defer func() { _ = owned.Close() }()
	out, _ := owned.Wait(ctx)
	if cbErr := fn(ctx, owned); cbErr != nil {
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
) (execution.ExecutionOutcome, bool, error) {
	var needPass bool
	var wantHash [32]byte
	var customOut execution.ExecutionOutcome
	p.withLock(func() {
		p.calls++
		needPass, wantHash, customOut = p.requirePass, p.passHash, p.outcome
		p.lastPromptPattern = req.PromptPattern()
	})
	if !needPass {
		return customOut, false, nil
	}
	if req.NonInteractive() || password == nil {
		return nil, false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	gotHash, err := hashSecretBox(password)
	if err != nil {
		return nil, false, err
	}
	if subtle.ConstantTimeCompare(wantHash[:], gotHash[:]) != 1 {
		return nil, false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	return customOut, true, nil
}

//xops:opaque
//xops:failclosed
type SimPrivilegedRemoteFS struct {
	simBase
	esc ports.PrivilegedStreamPort
	rfs *SimRemoteFS
}

func NewSimPrivilegedRemoteFS(esc ports.PrivilegedStreamPort, rfs *SimRemoteFS) *SimPrivilegedRemoteFS {
	if esc == nil {
		esc = NewSimPrivilegeEscalator()
	}
	if rfs == nil {
		rfs = NewSimRemoteFS(nil)
	}
	return &SimPrivilegedRemoteFS{simBase: newSimBase(nil), esc: esc, rfs: rfs}
}

func (p *SimPrivilegedRemoteFS) OpenPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return p.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (p *SimPrivilegedRemoteFS) OpenPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	passValid := password == nil || password.IsValid()
	modeOK := req.IsValid() && req.Mode() == ports.PrivilegeStreamModeSFTPServer
	if err := p.check(ctx, "priv.remotefs.open", opener != nil, modeOK, passValid); err != nil {
		return nil, err
	}
	stream, err := p.esc.OpenPrivilegedStream(ctx, opener, req, password, ports.ExecStreams{OnPrivilegeReady: onReady})
	if err != nil {
		return nil, err
	}
	return simports.NewOwnedRemoteFS(p.rfs, stream.Close), nil
}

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
	return p.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

//xops:syncclosure
func (p *SimPrivilegedRemoteFS) WithPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	passValid := password == nil || password.IsValid()
	modeOK := req.IsValid() && req.Mode() == ports.PrivilegeStreamModeSFTPServer
	if err := p.checkFn(ctx, fn != nil, "priv.remotefs", opener != nil, modeOK, passValid); err != nil {
		return err
	}
	stream, err := p.esc.OpenPrivilegedStream(ctx, opener, req, password, ports.ExecStreams{OnPrivilegeReady: onReady})
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	scoped := simports.NewRevokedRemoteFS(p.rfs)
	defer scoped.Revoke()
	return fn(ctx, scoped)
}
