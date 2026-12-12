package sim

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	SimEnvPort       = memtree.EnvPort
	SimTUNDevicePort = memtree.TUNDevicePort
	SimForwardHandle = memtree.ForwardHandle
	SimSSHAgent      = simports.SSHAgent
	SimX11Forward    = simports.X11Forward
	SimShellProbe    = simports.ShellProbe
	SimForwarder     = simports.Forwarder
)

func NewSimEnvPort(env map[string]string, id ports.LocalIdentityInfo) *SimEnvPort {
	return memtree.NewEnvPort(ErrSimNotInitialized, env, id)
}

func NewSimTUNDevicePort() *SimTUNDevicePort { return memtree.NewTUNDevicePort(ErrSimNotInitialized) }

func NewSimSSHAgent(keys ...ports.PublicKeyInfo) *SimSSHAgent { return simports.NewSSHAgent(keys...) }

func NewSimX11Forward(entropy ports.Entropy) *SimX11Forward {
	return simports.NewX11Forward(entropy)
}

func NewSimShellProbe(result ports.ShellProbeResult) *SimShellProbe {
	return simports.NewShellProbe(result)
}

func NewSimForwarder() *SimForwarder { return simports.NewForwarder() }

//xops:opaque
//xops:failclosed
type SimPrivilegeEscalator struct {
	simBase
	requirePass       bool
	passHash          [32]byte
	outcome           execution.ExecutionOutcome
	lastPromptPattern algebraic.Option[string]
	calls             int
}

func NewSimPrivilegeEscalator() *SimPrivilegeEscalator {
	return &SimPrivilegeEscalator{simBase: newSimBase(nil)}
}

func (p *SimPrivilegeEscalator) SetRequiredPassword(raw []byte) {
	p.withLock(func() {
		if len(raw) == 0 {
			p.requirePass, p.passHash = false, [32]byte{}
			return
		}
		p.requirePass, p.passHash = true, sha256.Sum256(raw)
	})
}
func (p *SimPrivilegeEscalator) SetOutcome(out execution.ExecutionOutcome) {
	p.withLock(func() { p.outcome = out })
}

func (p *SimPrivilegeEscalator) LastPromptPattern() algebraic.Option[string] {
	return withLockRet(&p.simBase, algebraic.None[string](), func() algebraic.Option[string] { return p.lastPromptPattern })
}

func (p *SimPrivilegeEscalator) CallCount() int {
	return withLockRet(&p.simBase, 0, func() int { return p.calls })
}

func (p *SimPrivilegeEscalator) RunPrivileged(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	passValid := password == nil || password.IsValid()
	scriptStdinOK := ports.ValidateExecStreamsForPlan(req.Command(), streams, false) == nil
	if err := p.check(ctx, "priv.run", opener != nil, req.IsValid(), passValid, scriptStdinOK); err != nil {
		return nil, err
	}
	var needPass bool
	var wantHash [32]byte
	var customOut execution.ExecutionOutcome
	p.withLock(func() {
		p.calls++
		needPass, wantHash, customOut = p.requirePass, p.passHash, p.outcome
		p.lastPromptPattern = req.PromptPattern()
	})
	if err := verifySimPrivPassword(needPass, req.NonInteractive(), wantHash, password); err != nil {
		return nil, err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	sessStreams := streams
	sessStreams.OnPrivilegeReady = nil
	if err := sess.Start(ctx, req.Command(), sessStreams); err != nil {
		return nil, err
	}
	if streams.OnPrivilegeReady != nil {
		streams.OnPrivilegeReady(needPass)
	}
	out, err := sess.Wait(ctx)
	if err != nil {
		return nil, err
	}
	if customOut != nil && customOut.IsValid() {
		return customOut, nil
	}
	return out, nil
}

func verifySimPrivPassword(
	needPass, nonInteractive bool,
	wantHash [32]byte,
	//xops:borrowed
	password *secret.SecretBox,
) error {
	if !needPass {
		return nil
	}
	if nonInteractive || password == nil {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	gotHash, err := hashSecretBox(password)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(wantHash[:], gotHash[:]) != 1 {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	return nil
}
