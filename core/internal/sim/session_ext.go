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

// SimEnvPort / SimTUNDevicePort / SimSSHAgent / SimShellProbe / SimForwarder / SimForwardHandle 为纯内存仿真端口公开别名。
type (
	SimEnvPort       = memtree.EnvPort
	SimTUNDevicePort = memtree.TUNDevicePort
	SimForwardHandle = memtree.ForwardHandle
	SimSSHAgent      = simports.SSHAgent
	SimShellProbe    = simports.ShellProbe
	SimForwarder     = simports.Forwarder
)

// NewSimEnvPort 创建预置环境变量快照与可选本机身份信息的仿真环境端口。
func NewSimEnvPort(env map[string]string, id ports.LocalIdentityInfo) *SimEnvPort {
	return memtree.NewEnvPort(ErrSimNotInitialized, env, id)
}

// NewSimTUNDevicePort 创建默认可用的纯内存本机 TUN/TAP 设备仿真器。
func NewSimTUNDevicePort() *SimTUNDevicePort { return memtree.NewTUNDevicePort(ErrSimNotInitialized) }

// NewSimSSHAgent 创建预置公钥且默认可用的 SSH Agent 仿真器。
func NewSimSSHAgent(keys ...ports.PublicKeyInfo) *SimSSHAgent { return simports.NewSSHAgent(keys...) }

// NewSimShellProbe 创建返回指定探测快照的仿真器（若传入零值则默认 POSIX sh 阶段 1 结果）。
func NewSimShellProbe(result ports.ShellProbeResult) *SimShellProbe {
	return simports.NewShellProbe(result)
}

// NewSimForwarder 创建纯内存 SSH 隧道转发仿真器。
func NewSimForwarder() *SimForwarder { return simports.NewForwarder() }

// SimPrivilegeEscalator 实现 ports.PrivilegeEscalationPort，仅以 SHA-256 摘要校验借用的提权口令（0 明文留存）。
//
//xops:opaque
//xops:failclosed
type SimPrivilegeEscalator struct {
	simBase
	requirePass       bool
	passHash          [32]byte
	outcome           execution.ExecutionOutcome
	lastPromptPattern algebraic.Option[string]
}

// NewSimPrivilegeEscalator 创建默认免密放行的远端提权仿真器。
func NewSimPrivilegeEscalator() *SimPrivilegeEscalator {
	return &SimPrivilegeEscalator{simBase: newSimBase(nil)}
}

// SetRequiredPassword 设置提权所需口令的摘要（传空切片关闭口令校验）；SetOutcome 预设自定义执行结果。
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

// LastPromptPattern 返回最近一次 RunPrivileged 请求携带的可选 PromptPattern（供测试观测）。
func (p *SimPrivilegeEscalator) LastPromptPattern() algebraic.Option[string] {
	return withLockRet(&p.simBase, algebraic.None[string](), func() algebraic.Option[string] { return p.lastPromptPattern })
}

// RunPrivileged 通过借用的 opener 打开远端会话并校验可选提权口令（参数级 //xops:borrowed 静态审计零逃逸）。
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
	// PlanKindScript 独占远端标准输入，严禁在打开会话前携带非空 streams.Stdin（与 sshnet/priv 契约对齐）。
	_, hasScript := req.Command().StdinPayload()
	scriptStdinOK := !hasScript || streams.Stdin == nil
	if err := p.check(ctx, "priv.run", opener != nil, req.IsValid(), passValid, scriptStdinOK); err != nil {
		return nil, err
	}
	var needPass bool
	var wantHash [32]byte
	var customOut execution.ExecutionOutcome
	p.withLock(func() {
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
	if err := sess.Start(ctx, req.Command(), streams); err != nil {
		return nil, err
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

// verifySimPrivPassword 校验可选提权口令哈希（参数级 //xops:borrowed 静态审计零逃逸）。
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
