package engine_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.DialerPort             = (*sftpSessDialer)(nil)
	_ ports.TransportConn          = (*sftpSessConn)(nil)
	_ ports.RemoteSession          = (*sftpSessRemoteSession)(nil)
	_ ports.PrivilegedRemoteFSPort = (*sftpSessPrivOpener)(nil)
	_ ports.ProcessPort            = (*spyLocalProcessPort)(nil)
	_ ports.Clock                  = (*sftpSessWatchClock)(nil)
)

type sftpSessWatchClock struct {
	*sim.SimClock
	armed   atomic.Int64
	armedCh chan struct{}
}

func newSFTPSessWatchClock() *sftpSessWatchClock {
	return &sftpSessWatchClock{
		SimClock: sim.NewSimClock(sim.DefaultBaseTime()),
		armedCh:  make(chan struct{}, 64),
	}
}

func (c *sftpSessWatchClock) bumpArmed() {
	c.armed.Add(1)
	select {
	case c.armedCh <- struct{}{}:
	default:
	}
}

func (c *sftpSessWatchClock) NewTimer(d time.Duration) ports.Timer {
	tm := c.SimClock.NewTimer(d)
	c.bumpArmed()
	return &sftpSessWatchTimer{Timer: tm, clk: c}
}

type sftpSessWatchTimer struct {
	ports.Timer
	clk *sftpSessWatchClock
}

func (t *sftpSessWatchTimer) Reset(d time.Duration) bool {
	ok := t.Timer.Reset(d)
	t.clk.bumpArmed()
	return ok
}

func (c *sftpSessWatchClock) waitArmed(t *testing.T, want int64) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for c.armed.Load() < want {
		select {
		case <-c.armedCh:
		case <-deadline:
			t.Fatalf("等待仿真时钟注册 %d 个 Timer 超时，当前=%d", want, c.armed.Load())
		}
	}
}

type sftpSessDialer struct {
	rfs          *sim.SimRemoteFS
	dialCalls    atomic.Int64
	openRFSCalls atomic.Int64
	shellOpens   atomic.Int64
	breakNextOp  atomic.Bool

	mu          sync.Mutex
	lastConn    *sftpSessConn
	onKeepAlive func(context.Context) error
	onExec      func(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) (execution.ExecutionOutcome, error)
	execCmds    []execution.CommandPlan
	execPTYs    []bool
}

func (d *sftpSessDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	d.dialCalls.Add(1)
	c := &sftpSessConn{dialer: d, dig: dig, ep: hop.Endpoint(), waitDone: make(chan struct{})}
	c.alive.Store(true)
	d.mu.Lock()
	d.lastConn = c
	d.mu.Unlock()
	return c, nil
}

func (d *sftpSessDialer) currentConn() *sftpSessConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastConn
}

func (d *sftpSessDialer) lastExecRecord() (execution.CommandPlan, bool, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.execCmds) == 0 {
		var z execution.CommandPlan
		return z, false, false
	}
	i := len(d.execCmds) - 1
	return d.execCmds[i], d.execPTYs[i], true
}

type sftpSessConn struct {
	dialer       *sftpSessDialer
	dig          plan.HopDigest
	ep           netaddr.Endpoint
	alive        atomic.Bool
	waitDone     chan struct{}
	waitDoneOnce sync.Once
}

func (c *sftpSessConn) HopDigest() plan.HopDigest  { return c.dig }
func (c *sftpSessConn) Endpoint() netaddr.Endpoint { return c.ep }
func (c *sftpSessConn) IsAlive() bool              { return c.alive.Load() }
func (c *sftpSessConn) WaitDone() <-chan struct{}  { return c.waitDone }

func (c *sftpSessConn) simulateDrop() {
	c.alive.Store(false)
	c.waitDoneOnce.Do(func() { close(c.waitDone) })
}

func (c *sftpSessConn) Close() error {
	c.simulateDrop()
	return nil
}

func (c *sftpSessConn) SendKeepalive(ctx context.Context) error {
	c.dialer.mu.Lock()
	fn := c.dialer.onKeepAlive
	c.dialer.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}

func (c *sftpSessConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	if !c.alive.Load() {
		return nil, ports.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.dialer.openRFSCalls.Add(1)
	return &sftpBreakableRFS{inner: c.dialer.rfs, dialer: c.dialer}, nil
}

func (c *sftpSessConn) OpenSession(_ context.Context) (ports.RemoteSession, error) {
	if !c.alive.Load() {
		return nil, ports.ErrClosed
	}
	return &sftpSessRemoteSession{dialer: c.dialer}, nil
}

func (c *sftpSessConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *sftpSessConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *sftpSessConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *sftpSessConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *sftpSessConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}

type sftpSessRemoteSession struct {
	dialer  *sftpSessDialer
	mu      sync.Mutex
	execOut execution.ExecutionOutcome
	execErr error
}

func (s *sftpSessRemoteSession) StdinPipe() (io.WriteCloser, error) { return nopWriteCloser{}, nil }
func (s *sftpSessRemoteSession) StdoutPipe() (io.Reader, error)     { return strings.NewReader(""), nil }
func (s *sftpSessRemoteSession) StderrPipe() (io.Reader, error)     { return strings.NewReader(""), nil }
func (s *sftpSessRemoteSession) ResizePTY(context.Context, ports.TerminalSize) error {
	return nil
}
func (s *sftpSessRemoteSession) Signal(context.Context, string) error { return nil }
func (s *sftpSessRemoteSession) Close() error                         { return nil }

func (s *sftpSessRemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.dialer.mu.Lock()
	s.dialer.execCmds = append(s.dialer.execCmds, cmd)
	s.dialer.execPTYs = append(s.dialer.execPTYs, streams.PTY.IsSome())
	fn := s.dialer.onExec
	s.dialer.mu.Unlock()
	var (
		out execution.ExecutionOutcome
		err error
	)
	if fn != nil {
		out, err = fn(ctx, cmd, streams)
	} else {
		wd := ""
		if p, ok := cmd.WorkDir().Get(); ok {
			wd = p.String()
		}
		if streams.Stdout != nil {
			_, _ = io.WriteString(streams.Stdout, "exec:"+wd+":"+cmd.Command()+"\n")
		}
		out, err = execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	s.mu.Lock()
	s.execOut, s.execErr = out, err
	s.mu.Unlock()
	return nil
}

func (s *sftpSessRemoteSession) StartShell(_ context.Context, streams ports.ExecStreams) error {
	s.dialer.shellOpens.Add(1)
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, "remote-shell-ready\n")
	}
	out, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	s.mu.Lock()
	s.execOut, s.execErr = out, err
	s.mu.Unlock()
	return nil
}

func (s *sftpSessRemoteSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.execOut == nil && s.execErr == nil {
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	return s.execOut, s.execErr
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

type sftpBreakableRFS struct {
	inner     ports.RemoteFSPort
	closeHook func() error
	dialer    *sftpSessDialer
	closed    atomic.Bool
}

func (b *sftpBreakableRFS) checkBroken() error {
	if b.closed.Load() {
		return ports.ErrClosed
	}
	if b.dialer != nil && b.dialer.breakNextOp.CompareAndSwap(true, false) {
		b.closed.Store(true)
		return ports.ErrClosed
	}
	return nil
}

func (b *sftpBreakableRFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if err := b.checkBroken(); err != nil {
		var z pathalg.RemotePath
		return z, err
	}
	return b.inner.RealPath(ctx, p)
}
func (b *sftpBreakableRFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.Stat(ctx, p)
}
func (b *sftpBreakableRFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.Lstat(ctx, p)
}
func (b *sftpBreakableRFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if err := b.checkBroken(); err != nil {
		return "", err
	}
	return b.inner.ReadLink(ctx, p)
}
func (b *sftpBreakableRFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	if err := b.checkBroken(); err != nil {
		return nil, err
	}
	return b.inner.ReadDir(ctx, dir)
}
func (b *sftpBreakableRFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteStatVFS
		return z, err
	}
	return b.inner.StatVFS(ctx, p)
}

//xops:syncclosure
//xops:borrowed
func (b *sftpBreakableRFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, lim ports.ReadLimits, fn func(io.Reader, int64) error) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.WithReadFile(ctx, p, lim, func(r io.Reader, sz int64) error { return fn(r, sz) })
}
func (b *sftpBreakableRFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, off int64, dst io.Writer, n int64) (int64, error) {
	if err := b.checkBroken(); err != nil {
		return 0, err
	}
	return b.inner.ReadChunk(ctx, p, off, dst, n)
}
func (b *sftpBreakableRFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, r io.Reader) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.WriteFileAtomic(ctx, p, spec, r)
}
func (b *sftpBreakableRFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, off int64, r io.Reader, n int64) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.WriteChunk(ctx, p, off, r, n)
}
func (b *sftpBreakableRFS) RenameAtomic(ctx context.Context, oldP, newP pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.RenameAtomic(ctx, oldP, newP, spec)
}
func (b *sftpBreakableRFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Chmod(ctx, p, perm)
}
func (b *sftpBreakableRFS) Chtimes(ctx context.Context, p pathalg.RemotePath, a, m time.Time) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Chtimes(ctx, p, a, m)
}
func (b *sftpBreakableRFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.MkdirAll(ctx, dir, perm)
}
func (b *sftpBreakableRFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Remove(ctx, p)
}
func (b *sftpBreakableRFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.RemoveDir(ctx, dir)
}
func (b *sftpBreakableRFS) Close() error {
	b.closed.Store(true)
	if b.closeHook != nil {
		return b.closeHook()
	}
	return nil
}

type sftpSessPrivOpener struct {
	inner     *sim.SimPrivilegedRemoteFS
	dialer    *sftpSessDialer
	openCalls atomic.Int64
}

func (p *sftpSessPrivOpener) OpenPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	p.openCalls.Add(1)
	rfs, err := p.inner.OpenPrivilegedRemoteFS(ctx, opener, req, password)
	if err != nil {
		return nil, err
	}
	return &sftpBreakableRFS{inner: rfs, closeHook: rfs.Close, dialer: p.dialer}, nil
}

//xops:syncclosure
func (p *sftpSessPrivOpener) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	p.openCalls.Add(1)
	return p.inner.WithPrivilegedRemoteFS(ctx, opener, req, password, fn)
}

type spyLocalProcessPort struct {
	inner            *sim.SimProcessPort
	runCalls         atomic.Int64
	interactiveCalls atomic.Int64
	mu               sync.Mutex
	lastSpec         ports.ProcessSpec
	lastStdinNil     bool
	lastStdinBytes   []byte
	onInteractive    func(ctx context.Context, spec ports.ProcessSpec, ioCfg ports.InteractiveProcessIO) (execution.ExitStatus, error)
}

func newSpyLocalProcessPort() *spyLocalProcessPort {
	return &spyLocalProcessPort{inner: sim.NewSimProcessPort()}
}

func (p *spyLocalProcessPort) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	p.runCalls.Add(1)
	p.mu.Lock()
	p.lastSpec = spec
	p.mu.Unlock()
	return p.inner.Run(ctx, spec, stdin)
}

func (p *spyLocalProcessPort) RunInteractive(ctx context.Context, spec ports.ProcessSpec, ioCfg ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	p.interactiveCalls.Add(1)
	p.mu.Lock()
	p.lastSpec = spec
	p.lastStdinNil = ioCfg.Stdin == nil
	fn := p.onInteractive
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, spec, ioCfg)
	}
	norm := ioCfg.Normalized()
	var inBytes []byte
	if norm.Stdin != nil {
		var err error
		inBytes, err = io.ReadAll(norm.Stdin)
		if err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	p.lastStdinBytes = bytes.Clone(inBytes)
	p.mu.Unlock()
	if norm.Stdout != nil {
		_, _ = io.WriteString(norm.Stdout, "stdout:"+spec.Command()+":"+strings.Join(spec.Args(), "|")+"\n")
		if len(inBytes) > 0 {
			_, _ = norm.Stdout.Write(inBytes)
		}
	}
	if norm.Stderr != nil {
		_, _ = io.WriteString(norm.Stderr, "stderr-ok\n")
	}
	return execution.NewExitCode(0), nil
}

func (p *spyLocalProcessPort) DialStdio(ctx context.Context, spec ports.ProcessSpec) (net.Conn, error) {
	return p.inner.DialStdio(ctx, spec)
}

func (p *spyLocalProcessPort) LookPath(file string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(file)) {
	case "powershell.exe":
		return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, nil
	case "zsh":
		return "/usr/bin/zsh", nil
	case "sh":
		return "/bin/sh", nil
	default:
		return "", ports.ErrNotFound
	}
}

func expectedDefaultInteractiveLocalShell() string {
	if runtime.GOOS == "windows" {
		return "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
	}
	return "/bin/zsh"
}

func (p *spyLocalProcessPort) totalCalls() int64 {
	return p.runCalls.Load() + p.interactiveCalls.Load()
}

type sftpSessRigOpts struct {
	profile         engine.PolicyProfile
	approvalThresh  security.RiskLevel
	blockedPatterns []string
	sudoPassword    []byte
	nodePrivPolicy  algebraic.Option[inventory.PrivilegePolicy]
	nodePrivRef     algebraic.Option[secret.Ref]
	hopServerAlive  algebraic.Option[algebraic.Duration]
	hopAliveCount   uint32
	interactiveTerm bool
}

type sftpSessRig struct {
	eng          *engine.Engine
	clk          *sftpSessWatchClock
	auditClust   *sim.SimAuditCluster
	auditSink    *sim.SimAuditSink
	scopedFS     *sim.SimScopedRootFS
	opReadFS     *sim.SimOperatorReadFS
	rfs          *sim.SimRemoteFS
	dialer       *sftpSessDialer
	esc          *sim.SimPrivilegeEscalator
	privRFS      *sftpSessPrivOpener
	proc         *spyLocalProcessPort
	inter        *sim.SimInteractionPort
	vault        *sim.SimVault
	localRoot    pathalg.LocalDir
	transferRoot pathalg.LocalDir
	artifactRoot pathalg.LocalDir
}

func newSFTPSessRig(t *testing.T, opts sftpSessRigOpts) *sftpSessRig {
	t.Helper()
	ctx := context.Background()
	clk := newSFTPSessWatchClock()
	rng := sim.NewSeededRand(20261205)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	localRoot, _ := pathalg.ParseLocalDir("/work-local")
	transferRoot, _ := pathalg.ParseLocalDir("/mcp-transfers")
	artifactRoot, _ := pathalg.ParseLocalDir("/mcp-artifacts")
	for _, dir := range []pathalg.LocalDir{localRoot, transferRoot, artifactRoot} {
		if err := scopedFS.EnsureRoot(dir, 0o700); err != nil {
			t.Fatalf("EnsureRoot(%s): %v", dir, err)
		}
	}
	opReadFS := sim.NewSimOperatorReadFS()
	rfs := sim.NewSimRemoteFS(clk)
	dialer := &sftpSessDialer{rfs: rfs}
	esc := sim.NewSimPrivilegeEscalator()
	if len(opts.sudoPassword) > 0 {
		esc.SetRequiredPassword(opts.sudoPassword)
	}
	privRFS := &sftpSessPrivOpener{inner: sim.NewSimPrivilegedRemoteFS(esc, rfs), dialer: dialer}
	proc := newSpyLocalProcessPort()
	vault := sim.NewSimVault(rng.Fork())
	inter := sim.NewSimInteractionPort(true)
	if len(opts.sudoPassword) > 0 {
		inter.SetReplies("", opts.sudoPassword)
		if ref, ok := opts.nodePrivRef.Get(); ok {
			if err := secret.WithBytes(opts.sudoPassword, func(box *secret.SecretBox) error {
				return vault.PutAndVerify(ctx, ref, box)
			}); err != nil {
				t.Fatalf("vault.PutAndVerify: %v", err)
			}
		}
	}
	invStore := buildSFTPSessInventory(t, opts)
	posixProbe, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash, OSFamily: "linux", ProbeStage: 2,
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult: %v", err)
	}
	localID, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "ws-local", LocalUser: "ops", LocalUID: "1000", HomeDir: localRoot.String(),
	})
	env := sim.NewSimEnvPort(map[string]string{"SHELL": "/bin/zsh", "TERM": "xterm-256color"}, localID)
	term := sim.NewSimTerminalPort(opts.interactiveTerm, 120, 40)

	prof := opts.profile
	if !prof.IsValid() {
		prof = engine.PolicyProfileDirectOperator
	}
	gCfg := engine.DefaultGuardrailConfig()
	if opts.approvalThresh.IsValid() {
		gCfg.ApprovalThreshold = opts.approvalThresh
	}
	gCfg.BlockedPatterns = opts.blockedPatterns

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    prof,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       scopedFS,
			OperatorReadFS: opReadFS,
			Env:            env,
			Terminal:       term,
			Process:        proc,
			Interaction:    inter,
		},
		Vault: engine.VaultConfig{
			Vault: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: esc,
			PrivilegedRemoteFS:  privRFS,
			ShellProbe:          sim.NewSimShellProbe(posixProbe),
			Dialer:              dialer,
		},
	})
	if err != nil {
		_ = auditSink.Close()
		t.Fatalf("engine.New: %v", err)
	}
	return &sftpSessRig{
		eng: eng, clk: clk, auditClust: auditClust, auditSink: auditSink,
		scopedFS: scopedFS, opReadFS: opReadFS, rfs: rfs, dialer: dialer,
		esc: esc, privRFS: privRFS, proc: proc, inter: inter, vault: vault,
		localRoot: localRoot, transferRoot: transferRoot, artifactRoot: artifactRoot,
	}
}

func buildSFTPSessInventory(t *testing.T, opts sftpSessRigOpts) *sim.SimInventoryStore {
	t.Helper()
	hid, _ := inventory.ParseHostID("h-sftp")
	ch, _ := netaddr.ParseCanonicalHost("10.88.0.10")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	iid, _ := inventory.ParseIdentityID("id-sftp")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nid, _ := inventory.ParseNodeID("sftp-node")
	nodeOpts := option.UnsetOptionLayer()
	if d, ok := opts.hopServerAlive.Get(); ok {
		nodeOpts = nodeOpts.WithServerAliveInterval(d)
	}
	if opts.hopAliveCount > 0 {
		nodeOpts = nodeOpts.WithServerAliveCountMax(opts.hopAliveCount)
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nid,
		HostRef:              hid,
		IdentityRef:          algebraic.Some(iid),
		Origin:               inventory.NewOriginManaged(),
		Options:              nodeOpts,
		Privilege:            opts.nodePrivPolicy,
		PrivilegePasswordRef: opts.nodePrivRef,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{host},
		Identities: []inventory.Identity{ident},
		Nodes:      []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	return store
}

func (r *sftpSessRig) close(t *testing.T) {
	t.Helper()
	if err := r.eng.Close(context.Background()); err != nil {
		t.Fatalf("Engine.Close: %v", err)
	}
	_ = r.auditSink.Close()
}

func mustSFTPRemotePath(t *testing.T, raw string) pathalg.RemotePath {
	t.Helper()
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", raw, err)
	}
	return p
}

func drainProgressEvents(ctx context.Context, st *events.OperationStream) []*events.TransferProgressEvent {
	var out []*events.TransferProgressEvent
	for ev, err := range st.All(ctx) {
		if err != nil {
			break
		}
		if pev, ok := ev.(*events.TransferProgressEvent); ok {
			out = append(out, pev)
		}
	}
	return out
}

func outcomeSucceeded(out execution.ExecutionOutcome) bool {
	comp, ok := out.(*execution.OutcomeCompleted)
	return ok && comp != nil && comp.IsValid() && comp.Status().IsSuccess()
}
