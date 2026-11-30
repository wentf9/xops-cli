package simports

import (
	"context"
	"net"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

// SSHAgent 实现 ports.SSHAgentPort 的纯内存 SSH Agent 通道、公钥列举与签名仿真器。
//
//xops:opaque
//xops:failclosed
type SSHAgent struct {
	simBase
	available bool
	keys      []ports.PublicKeyInfo
}

// NewSSHAgent 创建预置公钥且默认可用的 SSH Agent 仿真器。
func NewSSHAgent(keys ...ports.PublicKeyInfo) *SSHAgent {
	a := &SSHAgent{simBase: newSimBase(), available: true}
	for _, k := range keys {
		a.AddKey(k)
	}
	return a
}

// SetAvailable / AddKey 控制 Agent 可达状态与已加载公钥。
func (a *SSHAgent) SetAvailable(en bool) { a.withLock(func() { a.available = en }) }
func (a *SSHAgent) AddKey(pub ports.PublicKeyInfo) {
	if pub.IsValid() {
		a.withLock(func() { a.keys = append(a.keys, pub) })
	}
}

func (a *SSHAgent) checkAgentSpec(ctx context.Context, op string, spec algebraic.Option[inventory.AgentSpec], extraOK ...bool) error {
	sp, has := spec.Get()
	args := append([]bool{!has || sp.IsValid()}, extraOK...)
	if err := a.check(ctx, op, args...); err != nil {
		return err
	}
	if !withLockRet(&a.simBase, false, func() bool { return a.available }) {
		return ports.ErrSignerUnavailable
	}
	return nil
}

func (a *SSHAgent) DialAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	if err := a.checkAgentSpec(ctx, "agent.dial", spec); err != nil {
		return nil, err
	}
	return memtree.NewEchoConn("sim-ssh-agent"), nil
}

func (a *SSHAgent) ListAgentKeys(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	if err := a.checkAgentSpec(ctx, "agent.list", spec); err != nil {
		return nil, err
	}
	return withLockRet(&a.simBase, nil, func() []ports.PublicKeyInfo { return slices.Clone(a.keys) }), nil
}

func (a *SSHAgent) SignWithAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec], key inventory.KeyFingerprint, algorithm string, data []byte) (out ports.Signature, err error) {
	if err = a.checkAgentSpec(ctx, "agent.sign", spec, key.IsValid(), algorithm != ""); err != nil {
		return out, err
	}
	if !withLockRet(&a.simBase, false, func() bool {
		return slices.ContainsFunc(a.keys, func(k ports.PublicKeyInfo) bool { return k.Fingerprint().Equal(key) })
	}) {
		return out, ports.ErrSignerUnavailable
	}
	return simstate.SignSimKey("agent:", key, algorithm, data)
}

// ShellProbe 实现 ports.ShellProbePort 的两阶段远端 Shell 探测仿真器。
//
//xops:opaque
//xops:failclosed
type ShellProbe struct {
	simBase
	result ports.ShellProbeResult
}

// NewShellProbe 创建返回指定探测快照的仿真器（若传入零值则默认 POSIX sh 阶段 1 结果）。
func NewShellProbe(result ports.ShellProbeResult) *ShellProbe {
	if !result.IsValid() {
		result, _ = ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "linux", ProbeStage: 1, RawBanner: "POSIX sh",
		})
	}
	return &ShellProbe{simBase: newSimBase(), result: result}
}

// SetResult 更新仿真探测返回结果。
func (p *ShellProbe) SetResult(res ports.ShellProbeResult) {
	if res.IsValid() {
		p.withLock(func() { p.result = res })
	}
}

// ProbeShell 借用 SessionOpener 执行确定性远端 Shell 探测（参数级 //xops:borrowed 静态审计零逃逸）。
func (p *ShellProbe) ProbeShell(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (out ports.ShellProbeResult, err error) {
	if err = p.check(ctx, "probe.shell", opener != nil); err != nil {
		return out, err
	}
	res := withLockRet(&p.simBase, out, func() ports.ShellProbeResult { return p.result })
	for range res.ProbeStage() {
		sess, sErr := opener.OpenSession(ctx)
		if sErr != nil {
			return out, sErr
		}
		_ = sess.Close()
	}
	return res, nil
}

// Forwarder 实现 ports.ForwarderPort，返回持留池钉选传输的 *memtree.ForwardHandle（满足 pool.ManagedResource）。
//
//xops:opaque
//xops:failclosed
type Forwarder struct {
	simBase
	lastBindOpts ports.ForwardBindOptions
}

// NewForwarder 创建纯内存 SSH 隧道转发仿真器。
func NewForwarder() *Forwarder { return &Forwarder{simBase: newSimBase()} }

// LastBindOptions 返回最近一次通过参数校验的 StartForward 绑定选项快照（供单测断言策略透传闭环）。
func (f *Forwarder) LastBindOptions() (out ports.ForwardBindOptions) {
	return withLockRet(&f.simBase, out, func() ports.ForwardBindOptions { return f.lastBindOpts })
}

// StartForward 启动单条受管隧道转发并持留非借用 transport 直至 ForwardHandle.Close()（支持启动后持续打开新通道）。
func (f *Forwarder) StartForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	if err := f.check(ctx, "forward.start", transport != nil, spec.IsValid(), opts.IsValid()); err != nil {
		return nil, err
	}
	f.withLock(func() { f.lastBindOpts = opts })
	bound, closer, err := memtree.OpenSimForwardChannel(ctx, transport, spec)
	if err != nil {
		return nil, err
	}
	return memtree.NewForwardHandle(spec, bound, transport, closer), nil
}
