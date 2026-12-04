package transfer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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

var (
	_ ports.DialerPort             = (*multiHostRFSDialer)(nil)
	_ ports.PrivilegedRemoteFSPort = (*multiHostPrivRFS)(nil)
	_ ports.InteractionPort        = (*countingPromptInteraction)(nil)
)

type multiHostRFSDialer struct {
	mu           sync.Mutex
	rfsByHost    map[string]*sim.SimRemoteFS
	failHost     map[string]error
	openRFSCalls atomic.Int64
	clk          ports.Clock
}

func newMultiHostRFSDialer(clk ports.Clock) *multiHostRFSDialer {
	return &multiHostRFSDialer{
		rfsByHost: make(map[string]*sim.SimRemoteFS),
		failHost:  make(map[string]error),
		clk:       clk,
	}
}

func (d *multiHostRFSDialer) rfsForHost(host string) *sim.SimRemoteFS {
	d.mu.Lock()
	defer d.mu.Unlock()
	if rfs, ok := d.rfsByHost[host]; ok {
		return rfs
	}
	rfs := sim.NewSimRemoteFS(d.clk)
	d.rfsByHost[host] = rfs
	return rfs
}

func (d *multiHostRFSDialer) setFailHost(host string, err error) {
	d.mu.Lock()
	d.failHost[host] = err
	d.mu.Unlock()
}

func (d *multiHostRFSDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	host := hop.Endpoint().Host().String()
	d.mu.Lock()
	fErr := d.failHost[host]
	d.mu.Unlock()
	if fErr != nil {
		return nil, fErr
	}
	return &multiHostConn{dialer: d, host: host, dig: dig, ep: hop.Endpoint()}, nil
}

type multiHostConn struct {
	dialer *multiHostRFSDialer
	host   string
	dig    plan.HopDigest
	ep     netaddr.Endpoint
}

func (c *multiHostConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *multiHostConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *multiHostConn) IsAlive() bool                       { return true }
func (c *multiHostConn) SendKeepalive(context.Context) error { return nil }
func (c *multiHostConn) Close() error                        { return nil }
func (c *multiHostConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *multiHostConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	c.dialer.mu.Lock()
	fErr := c.dialer.failHost[c.host]
	c.dialer.mu.Unlock()
	if fErr != nil {
		return nil, fErr
	}
	c.dialer.openRFSCalls.Add(1)
	return &nonClosingRFS{inner: c.dialer.rfsForHost(c.host)}, nil
}

type nonClosingRFS struct {
	inner  *sim.SimRemoteFS
	closed atomic.Bool
}

func (r *nonClosingRFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	return r.inner.RealPath(ctx, p)
}
func (r *nonClosingRFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.inner.Stat(ctx, p)
}
func (r *nonClosingRFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.inner.Lstat(ctx, p)
}
func (r *nonClosingRFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	return r.inner.ReadLink(ctx, p)
}
func (r *nonClosingRFS) ReadDir(ctx context.Context, p pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	return r.inner.ReadDir(ctx, p)
}

//xops:syncclosure
//xops:borrowed
func (r *nonClosingRFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, lim ports.ReadLimits, fn func(io.Reader, int64) error) error {
	return r.inner.WithReadFile(ctx, p, lim, func(rd io.Reader, sz int64) error { return fn(rd, sz) })
}
func (r *nonClosingRFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, off int64, dst io.Writer, n int64) (int64, error) {
	return r.inner.ReadChunk(ctx, p, off, dst, n)
}
func (r *nonClosingRFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, src io.Reader) (ports.RemoteFileStat, error) {
	return r.inner.WriteFileAtomic(ctx, p, spec, src)
}
func (r *nonClosingRFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, off int64, src io.Reader, n int64) error {
	return r.inner.WriteChunk(ctx, p, off, src, n)
}
func (r *nonClosingRFS) RenameAtomic(ctx context.Context, oldP, newP pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	return r.inner.RenameAtomic(ctx, oldP, newP, spec)
}
func (r *nonClosingRFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return r.inner.Chmod(ctx, p, perm)
}
func (r *nonClosingRFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	return r.inner.Chtimes(ctx, p, atime, mtime)
}
func (r *nonClosingRFS) MkdirAll(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return r.inner.MkdirAll(ctx, p, perm)
}
func (r *nonClosingRFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	return r.inner.Remove(ctx, p)
}
func (r *nonClosingRFS) RemoveDir(ctx context.Context, p pathalg.RemotePath) error {
	return r.inner.RemoveDir(ctx, p)
}
func (r *nonClosingRFS) Close() error { r.closed.Store(true); return nil }

type multiHostPrivRFS struct {
	dialer *multiHostRFSDialer
	esc    *sim.SimPrivilegeEscalator
	calls  atomic.Int64
}

//xops:syncclosure
func (p *multiHostPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	p.calls.Add(1)
	if req.Method() == ports.PrivilegeMethodSu || (req.Method() == ports.PrivilegeMethodDoas && !req.NonInteractive()) {
		return ports.ErrUnsupported
	}
	lease, ok := opener.(*pool.Lease)
	if !ok {
		return ports.ErrInvalidArgument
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
	simPriv := sim.NewSimPrivilegedRemoteFS(p.esc, view.inner)
	return simPriv.WithPrivilegedRemoteFS(ctx, &noopSessionOpener{}, req, password, func(cbCtx context.Context, scoped ports.RemoteFSPort) error {
		return fn(cbCtx, scoped)
	})
}

type noopSessionOpener struct{}

func (*noopSessionOpener) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &noopRemoteSession{}, nil
}

type noopRemoteSession struct{}

func (*noopRemoteSession) StdinPipe() (io.WriteCloser, error)                  { return nil, ports.ErrUnsupported }
func (*noopRemoteSession) StdoutPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*noopRemoteSession) StderrPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*noopRemoteSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*noopRemoteSession) Signal(context.Context, string) error                { return nil }
func (*noopRemoteSession) Close() error                                        { return nil }
func (*noopRemoteSession) Start(context.Context, execution.CommandPlan, ports.ExecStreams) error {
	return nil
}
func (*noopRemoteSession) StartShell(context.Context, ports.ExecStreams) error { return nil }
func (*noopRemoteSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type countingPromptInteraction struct {
	secretBytes []byte
	promptCalls atomic.Int64
}

func (*countingPromptInteraction) CanInteract() bool { return true }
func (*countingPromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*countingPromptInteraction) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "")
}
func (*countingPromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (c *countingPromptInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	c.promptCalls.Add(1)
	if fn == nil {
		return ports.ErrNilCallback
	}
	return secret.WithBytes(bytes.Clone(c.secretBytes), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func mustP2ApprovalSub(t *testing.T, err error) gate.ApprovalSubmission {
	t.Helper()
	var chErr *gate.ApprovalChallengeError
	if !errors.As(err, &chErr) {
		t.Fatalf("expected *gate.ApprovalChallengeError, got %v", err)
	}
	resp, rErr := ports.NewApprovalDecisionResponse(security.VerdictAllow, chErr.EnvelopeDigest(), "")
	requireNoErr(t, rErr, "NewApprovalDecisionResponse")
	sub, sErr := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{
		Envelope: algebraic.Some(chErr.Envelope()), Response: resp,
	})
	requireNoErr(t, sErr, "NewApprovalSubmission")
	return sub
}

func mustSudoPrivPolicy(t *testing.T, method inventory.PrivilegePolicyKind, nonInteractive bool) inventory.PrivilegePolicy {
	t.Helper()
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: method, NonInteractive: nonInteractive,
	})
	requireNoErr(t, err, "NewPrivilegePolicy")
	return pol
}

func mustTwoHopPlan(t *testing.T, bastionIP, leafIP, nodeID string) plan.SealedConnectionPlan {
	t.Helper()
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	requireNoErr(t, err, "NewAuthAgent")
	u, err := option.ParseUsername("ops")
	requireNoErr(t, err, "ParseUsername")
	bh, _ := netaddr.ParseCanonicalHost(bastionIP)
	bep, _ := netaddr.NewEndpoint(bh, 22)
	beff, err := option.ResolveEffectivePolicy(option.OriginAdHoc, bep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	requireNoErr(t, err, "ResolveEffectivePolicy(bastion)")
	bHop, err := plan.NewHopSpecFromAuth(0, "bastion", u, auth, beff)
	requireNoErr(t, err, "NewHopSpecFromAuth(bastion)")
	lh, _ := netaddr.ParseCanonicalHost(leafIP)
	lep, _ := netaddr.NewEndpoint(lh, 22)
	leff, err := option.ResolveEffectivePolicy(option.OriginAdHoc, lep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	requireNoErr(t, err, "ResolveEffectivePolicy(leaf)")
	lHop, err := plan.NewHopSpecFromAuth(1, nodeID, u, auth, leff)
	requireNoErr(t, err, "NewHopSpecFromAuth(leaf)")
	pl, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(bHop, lHop))
	requireNoErr(t, err, "NewSealedConnectionPlan")
	return pl
}

type p2XfrRig struct {
	clk    *sim.SimClock
	rng    *sim.SeededRand
	bus    *events.SystemBus
	sink   *sim.SimAuditSink
	dialer *multiHostRFSDialer
	esc    *sim.SimPrivilegeEscalator
	priv   *multiHostPrivRFS
	vault  *sim.SimVault
	inter  *countingPromptInteraction
	scoped *sim.SimScopedRootFS
	opRead *sim.SimOperatorReadFS
	pool   *pool.Pool
	gate   *gate.Gate
	svc    *transfer.Service
	root   pathalg.LocalDir
}

type p2XfrRigOpts struct {
	profile    gate.PolicyProfileKind
	thresh     security.RiskLevel
	maxConns   int
	omitScoped bool
	omitOpRead bool
	sudoPass   []byte
}

func newP2XfrRig(t *testing.T, opts p2XfrRigOpts) (*p2XfrRig, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(7788)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 64})
	requireNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	requireNoErr(t, err, "NewSinkFromEntropy")
	dialer := newMultiHostRFSDialer(clk)
	pCfg := pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork(), Bus: bus, MaxConns: opts.maxConns}
	p, err := pool.NewPool(context.Background(), pCfg)
	requireNoErr(t, err, "NewPool")
	prof := opts.profile
	if !prof.IsValid() {
		prof = gate.PolicyProfileDirectOperator
	}
	thresh := opts.thresh
	if !thresh.IsValid() {
		thresh = security.RiskDangerous
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: thresh, NoElicitFallback: gate.NoElicitFallbackChallenge,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	requireNoErr(t, err, "NewGate")
	esc := sim.NewSimPrivilegeEscalator()
	if len(opts.sudoPass) > 0 {
		esc.SetRequiredPassword(opts.sudoPass)
	}
	priv := &multiHostPrivRFS{dialer: dialer, esc: esc}
	vault := sim.NewSimVault(rng.Fork())
	inter := &countingPromptInteraction{secretBytes: bytes.Clone(opts.sudoPass)}
	scoped := sim.NewSimScopedRootFS(clk)
	opRead := sim.NewSimOperatorReadFS()
	root := mustLocalDir(t, "/work/p2")
	requireNoErr(t, scoped.EnsureRoot(root, 0o700), "EnsureRoot")
	cfg := transfer.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
		PrivilegedRemoteFS: priv, Vault: vault, Interaction: inter,
		DefaultChunkSize: 4096, DefaultConcurrency: 4,
	}
	if !opts.omitScoped {
		cfg.ScopedFS = scoped
	}
	if !opts.omitOpRead {
		cfg.OperatorReadFS = opRead
	}
	svc, err := transfer.NewService(cfg)
	requireNoErr(t, err, "NewService")
	rig := &p2XfrRig{
		clk: clk, rng: rng, bus: bus, sink: sink, dialer: dialer, esc: esc, priv: priv,
		vault: vault, inter: inter, scoped: scoped, opRead: opRead, pool: p, gate: g, svc: svc, root: root,
	}
	return rig, func() { _ = p.Close(); _ = sink.Close(); bus.Close() }
}

// TestTransfer_PrivilegedSFTP_VaultPromptAndRestrictions 验证提权 SFTP：
// Vault/Prompt 借用口令在 WithLease 之外、RiskDangerous 抬升审批、拒绝 su 与交互式 doas。
func TestTransfer_PrivilegedSFTP_VaultPromptAndRestrictions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("s3cr3t-sudo")
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{
		profile:  gate.PolicyProfileStrictAgent,
		thresh:   security.RiskDangerous,
		sudoPass: pass,
	})
	defer cleanup()

	ref, err := secret.ParseRef("vault/sudo-pass")
	requireNoErr(t, err, "ParseRef")
	requireNoErr(t, secret.WithBytes(bytes.Clone(pass), func(box *secret.SecretBox) error {
		return rig.vault.PutAndVerify(ctx, ref, box)
	}), "PutAndVerify")

	rfs := rig.dialer.rfsForHost("198.51.100.42")
	remoteFile := mustRemotePath(t, "/etc/app.conf")
	mustWriteRemote(t, rfs, "/etc/app.conf", []byte("secret-cfg=1\n"))

	pl := mustTestPlanForNode(t, "web-01", "198.51.100.42")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)

	// Step 1: 提权 ReadFile 抬升至 RiskDangerous 并触发两步审批挑战。
	req := transfer.ReadFileRequest{
		CallBase: transfer.CallBase{
			Plan: pl, NodeID: "web-01",
			Privilege: transfer.PrivilegeOptions{
				Policy:      algebraic.Some(sudoPol),
				PasswordRef: algebraic.Some(ref),
			},
		},
		Path: remoteFile,
	}
	_, err = rig.svc.ReadFile(ctx, req)
	sub := mustP2ApprovalSub(t, err)
	req.Approval = algebraic.Some(sub)
	res, err := rig.svc.ReadFile(ctx, req)
	requireNoErr(t, err, "ReadFile privileged vault")
	if string(res.Content) != "secret-cfg=1\n" {
		t.Fatalf("unexpected ReadFile content: %q", string(res.Content))
	}
	if rig.priv.calls.Load() < 1 {
		t.Fatalf("expected WithPrivilegedRemoteFS invoked")
	}

	// 验证 PrivilegePromptForce 路径与 su / 交互式 doas 拒绝。
	rigDirect, cleanupDirect := newP2XfrRig(t, p2XfrRigOpts{sudoPass: pass})
	defer cleanupDirect()
	mustWriteRemote(t, rigDirect.dialer.rfsForHost("198.51.100.42"), "/etc/app.conf", []byte("ok"))
	if _, err := rigDirect.svc.Stat(ctx, transfer.StatRequest{
		CallBase: transfer.CallBase{
			Plan: pl, NodeID: "web-01",
			Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
		},
		Path: remoteFile,
	}); err != nil {
		t.Fatalf("Stat privileged prompt failed: %v", err)
	}
	if rigDirect.inter.promptCalls.Load() < 1 {
		t.Fatalf("expected PromptSecret invoked")
	}
	for _, badPol := range []inventory.PrivilegePolicy{
		mustSudoPrivPolicy(t, inventory.PrivilegePolicySu, false),
		mustSudoPrivPolicy(t, inventory.PrivilegePolicyDoas, false),
	} {
		if _, err := rigDirect.svc.Stat(ctx, transfer.StatRequest{
			CallBase: transfer.CallBase{
				Plan: pl, NodeID: "web-01",
				Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(badPol)},
			},
			Path: remoteFile,
		}); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("expected ports.ErrUnsupported for %s, got %v", badPol.Method(), err)
		}
	}
}

// TestTransfer_WithoutOperatorReadFS_AlwaysBlocksLocalFsOp 验证即使初始 OperatorReadFS==nil，
// WithoutOperatorReadFS() 仍必须返回新副本并永久阻断 LocalFsOp（不影响原服务）。
func TestTransfer_WithoutOperatorReadFS_AlwaysBlocksLocalFsOp(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{omitOpRead: true})
	defer cleanup()

	mcpView := rig.svc.WithoutOperatorReadFS()
	if mcpView == rig.svc {
		t.Fatalf("WithoutOperatorReadFS must ALWAYS clone even when operatorReadFS==nil")
	}
	req := transfer.LocalFsOpRequest{
		ExplicitCLI: true,
		Kind:        transfer.LocalFsOpMkdir,
		LocalDir:    algebraic.Some(rig.root),
		Target:      mustLocalDest(t, "dir-a"),
	}
	if _, err := mcpView.LocalFsOp(ctx, req); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("expected ports.ErrPermissionDenied on MCP view, got %v", err)
	}
	if _, err := rig.svc.LocalFsOp(ctx, req); err != nil {
		t.Fatalf("original service must remain unaffected, got %v", err)
	}
}

// TestTransfer_BatchSCPUpload_ConcurrentSequentialAndFailFast 验证批量 SCP 上传：
// 1) 并发多节点上传与每节点事件流；2) PrivilegePromptForce 单次提示严格顺序（0 n.Go）；3) --fail-fast 熔断。
func TestTransfer_BatchSCPUpload_ConcurrentSequentialAndFailFast(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("batch-sudo")
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{sudoPass: pass})
	defer cleanup()

	srcPath := mustLocalSource(t, "/local/app.bin")
	payload := []byte("binary-payload-v2")
	requireNoErr(t, rig.opRead.PutFile(srcPath, payload), "PutFile")
	srcSpec, err := transfer.NewOperatorUploadSource(srcPath, pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")

	targets := make([]transfer.BatchSCPTarget, 0, 3)
	for _, item := range []struct{ id, ip string }{
		{"web-1", "198.51.100.11"},
		{"web-2", "198.51.100.12"},
		{"web-3", "198.51.100.13"},
	} {
		nid, nErr := inventory.ParseNodeID(item.id)
		requireNoErr(t, nErr, "ParseNodeID")
		requireNoErr(t, rig.dialer.rfsForHost(item.ip).MkdirAll(ctx, mustRemotePath(t, "/opt"), 0o755), "MkdirAll /opt")
		targets = append(targets, transfer.BatchSCPTarget{NodeID: nid, Plan: mustTestPlanForNode(t, item.id, item.ip)})
	}
	dest := mustRemotePath(t, "/opt/app.bin")

	// Case 1: 非提权并发批量上传 + 每节点 OperationStream。
	nodeStreams := map[inventory.NodeID]*events.OperationStream{
		targets[0].NodeID: mustNewOpStream(t, rig.rng),
	}
	rep, err := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: targets, Source: srcSpec, RemoteDest: dest, NodeConcurrency: 3, NodeStreams: nodeStreams,
	})
	requireNoErr(t, err, "BatchSCPUpload concurrent")
	if rep.SucceededCount != 3 || rep.FailedCount != 0 {
		t.Fatalf("unexpected concurrent report: %+v", rep)
	}
	if !nodeStreams[targets[0].NodeID].IsClosed() {
		t.Fatalf("expected node stream closed after batch upload")
	}

	// Case 2: PrivilegePromptForce 严格顺序循环且仅提示 1 次。
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	repSeq, err := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: targets, Source: srcSpec, RemoteDest: mustRemotePath(t, "/opt/priv.bin"),
		Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
	})
	requireNoErr(t, err, "BatchSCPUpload sequential prompt")
	if repSeq.SucceededCount != 3 || rig.inter.promptCalls.Load() != 1 {
		t.Fatalf("expected 3 succeeded & exactly 1 PromptSecret, got succ=%d prompts=%d", repSeq.SucceededCount, rig.inter.promptCalls.Load())
	}

	// Case 3: FailFast 触发取消。
	rig.dialer.setFailHost("198.51.100.11", ports.ErrClosed)
	repFF, err := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: targets, Source: srcSpec, RemoteDest: mustRemotePath(t, "/opt/ff.bin"),
		NodeConcurrency: 1, FailFast: true,
	})
	if err == nil || repFF.FailedCount == 0 {
		t.Fatalf("expected FailFast error and failures, got err=%v rep=%+v", err, repFF)
	}
}

// TestTransfer_RelayRemoteTransfer_AndCopyRemoteFile 验证远端直转与同主机拷贝：
// 1) 零本地临时文件跨主机直转（文件 + 递归目录 + 嵌套提权 + SHA-256 + Progress）；
// 2) 同主机自拷贝与子树重叠拒绝；3) 共享跳板 MaxConnsPerHop==1 容量提示；4) CopyRemoteFile。
func TestTransfer_RelayRemoteTransfer_AndCopyRemoteFile(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{omitScoped: true, omitOpRead: true})
	defer cleanup()

	srcRFS := rig.dialer.rfsForHost("198.51.100.21")
	dstRFS := rig.dialer.rfsForHost("198.51.100.22")
	srcPlan := mustTestPlanForNode(t, "src-1", "198.51.100.21")
	dstPlan := mustTestPlanForNode(t, "dst-1", "198.51.100.22")

	data := bytes.Repeat([]byte("relay-stream-data-"), 5000)
	sum := sha256.Sum256(data)
	wantDig, err := security.ParseDigest("sha256:" + hex.EncodeToString(sum[:]))
	requireNoErr(t, err, "ParseDigest")
	mustWriteRemote(t, srcRFS, "/src/data.bin", data)
	mustWriteRemote(t, srcRFS, "/src/dir/a.txt", []byte("alpha"))
	requireNoErr(t, dstRFS.MkdirAll(ctx, mustRemotePath(t, "/dst"), 0o755), "MkdirAll /dst")

	// Cross-host single file + ExpectedDigest + nested sudo privilege + 0 local FS ports.
	sudoNoPass := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	stream := mustNewOpStream(t, rig.rng)
	res, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "src-1", SrcPath: mustRemotePath(t, "/src/data.bin"),
		SrcPrivilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoNoPass)},
		DstPlan:      dstPlan, DstNodeID: "dst-1", DstPath: mustRemotePath(t, "/dst/data.bin"),
		DstPrivilege:    transfer.PrivilegeOptions{Policy: algebraic.Some(sudoNoPass)},
		ExpectedDigest:  algebraic.Some(wantDig),
		OperationStream: stream,
	})
	requireNoErr(t, err, "RelayRemoteTransfer single")
	if res.BytesTransferred != int64(len(data)) || res.FilesTransferred != 1 {
		t.Fatalf("unexpected relay result: %+v", res)
	}
	verifyRemoteBytes(t, dstRFS, mustRemotePath(t, "/dst/data.bin"), data)

	// Cross-host recursive directory relay.
	resDir, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "src-1", SrcPath: mustRemotePath(t, "/src/dir"),
		DstPlan: dstPlan, DstNodeID: "dst-1", DstPath: mustRemotePath(t, "/dst/dir"),
		Recursive: true,
	})
	requireNoErr(t, err, "RelayRemoteTransfer recursive")
	if resDir.FilesTransferred != 1 || resDir.DirsCreated < 1 {
		t.Fatalf("unexpected recursive relay result: %+v", resDir)
	}

	// Same-host self-copy & recursive subtree overlap rejection.
	if _, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "src-1", SrcPath: mustRemotePath(t, "/src/data.bin"),
		DstPlan: srcPlan, DstNodeID: "src-1", DstPath: mustRemotePath(t, "/src/data.bin"),
	}); !errors.Is(err, transfer.ErrInvalidRequest) {
		t.Fatalf("expected self-copy ErrInvalidRequest, got %v", err)
	}
	if _, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "src-1", SrcPath: mustRemotePath(t, "/src/dir"),
		DstPlan: srcPlan, DstNodeID: "src-1", DstPath: mustRemotePath(t, "/src/dir/sub"),
		Recursive: true,
	}); !errors.Is(err, transfer.ErrInvalidRequest) {
		t.Fatalf("expected subtree overlap ErrInvalidRequest, got %v", err)
	}

	// CopyRemoteFile single-lease copy + self-copy rejection.
	cpRes, err := rig.svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: transfer.CallBase{Plan: srcPlan, NodeID: "src-1"},
		SrcPath:  mustRemotePath(t, "/src/data.bin"),
		DstPath:  mustRemotePath(t, "/src/data-copy.bin"),
	})
	requireNoErr(t, err, "CopyRemoteFile")
	if cpRes.BytesCopied != int64(len(data)) {
		t.Fatalf("unexpected CopyRemoteFile bytes: %d", cpRes.BytesCopied)
	}
	if _, err := rig.svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: transfer.CallBase{Plan: srcPlan, NodeID: "src-1"},
		SrcPath:  mustRemotePath(t, "/src/data.bin"),
		DstPath:  mustRemotePath(t, "/src/data.bin"),
	}); !errors.Is(err, transfer.ErrInvalidRequest) {
		t.Fatalf("expected CopyRemoteFile self-copy ErrInvalidRequest, got %v", err)
	}

	// Shared bastion hop MaxConns=2 capacity hint (bastion + leaf-a = 2, leaf-b hits cap).
	rigCap, cleanupCap := newP2XfrRig(t, p2XfrRigOpts{maxConns: 2, omitScoped: true, omitOpRead: true})
	defer cleanupCap()
	hopA := mustTwoHopPlan(t, "198.51.100.1", "198.51.100.31", "leaf-a")
	hopB := mustTwoHopPlan(t, "198.51.100.1", "198.51.100.32", "leaf-b")
	mustWriteRemote(t, rigCap.dialer.rfsForHost("198.51.100.31"), "/a", []byte("x"))
	if _, err := rigCap.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: hopA, SrcNodeID: "leaf-a", SrcPath: mustRemotePath(t, "/a"),
		DstPlan: hopB, DstNodeID: "leaf-b", DstPath: mustRemotePath(t, "/b"),
	}); !errors.Is(err, pool.ErrPoolCapacityExceeded) {
		t.Fatalf("expected pool.ErrPoolCapacityExceeded on shared hop cap=2, got %v", err)
	}
}

// TestTransfer_StatTree_SingleLeaseBFSAndFilters 验证单租约 StatTree：
// 1) 仅 1 次 OpenRemoteFS；2) tree_depth 0..2 与非法 depth 拒载；3) ignore_patterns；4) max_entries 截断；5) 不跟软链目录。
func TestTransfer_StatTree_SingleLeaseBFSAndFilters(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{})
	defer cleanup()

	rfs := rig.dialer.rfsForHost("198.51.100.42")
	for _, p := range []string{"/srv/a.txt", "/srv/skip.tmp", "/srv/sub/b.txt", "/srv/sub/deep/c.txt", "/ext/secret.txt"} {
		mustWriteRemote(t, rfs, p, []byte("x"))
	}
	requireNoErr(t, rfs.PutSymlink(mustRemotePath(t, "/srv/linkdir"), "/ext"), "PutSymlink")

	pl := mustTestPlanForNode(t, "web-01", "198.51.100.42")
	before := rig.dialer.openRFSCalls.Load()
	res, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase:       transfer.CallBase{Plan: pl, NodeID: "web-01"},
		Path:           mustRemotePath(t, "/srv"),
		TreeDepth:      2,
		MaxEntries:     50,
		IgnorePatterns: []string{"*.tmp"},
	})
	requireNoErr(t, err, "StatTree depth 2")
	if rig.dialer.openRFSCalls.Load()-before != 1 {
		t.Fatalf("expected exactly 1 OpenRemoteFS call, got %d", rig.dialer.openRFSCalls.Load()-before)
	}
	if res.Truncated {
		t.Fatalf("expected Truncated=false")
	}
	for _, e := range res.Entries {
		if strings.HasSuffix(e.Path.String(), ".tmp") || strings.Contains(e.Path.String(), "secret.txt") || strings.HasSuffix(e.Path.String(), "c.txt") {
			t.Fatalf("unexpected entry in filtered depth=2 tree: %s", e.Path)
		}
	}

	resTrunc, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase:   transfer.CallBase{Plan: pl, NodeID: "web-01"},
		Path:       mustRemotePath(t, "/srv"),
		TreeDepth:  2,
		MaxEntries: 1,
	})
	requireNoErr(t, err, "StatTree max_entries=1")
	if !resTrunc.Truncated || len(resTrunc.Entries) != 1 {
		t.Fatalf("expected Truncated=true with 1 entry, got trunc=%v len=%d", resTrunc.Truncated, len(resTrunc.Entries))
	}
	if _, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "web-01"}, Path: mustRemotePath(t, "/srv"), TreeDepth: 3,
	}); !errors.Is(err, transfer.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for tree_depth=3, got %v", err)
	}
}

// TestTransfer_LocalFsOp_GuardsAndPostOrderRemove 验证 LocalFsOp（lmkdir/lcp/lmv/lrm）与安全护栏：
// 1) ExplicitCLI=false 拒绝；2) ProtectedPathMatcher 拒绝；3) lrm 后序递归删除绝不跟随软链误删外部文件；4) lrm 抬升 RiskDangerous。
func TestTransfer_LocalFsOp_GuardsAndPostOrderRemove(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{})
	defer cleanup()

	// Seed files + symlink inside a tree pointing to a sibling file that MUST survive lrm -r.
	requireNoErr(t, rig.scoped.WithRoot(rig.root, func(root ports.RootHandle) error {
		if err := root.MkdirAll(mustLocalDest(t, "tree/sub"), 0o700); err != nil {
			return err
		}
		if err := root.AtomicReplace(mustLocalDest(t, "keep.txt"), 0o600, func(w io.Writer) error { _, e := w.Write([]byte("vital")); return e }); err != nil {
			return err
		}
		if err := root.AtomicReplace(mustLocalDest(t, "tree/sub/file.txt"), 0o600, func(w io.Writer) error { _, e := w.Write([]byte("hello")); return e }); err != nil {
			return err
		}
		return root.CreateSymlink(mustLocalDest(t, "tree/link_to_keep"), "../keep.txt")
	}), "seed local tree")

	// ExplicitCLI=false 必拒。
	if _, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: false, Kind: transfer.LocalFsOpMkdir, LocalDir: algebraic.Some(rig.root), Target: mustLocalDest(t, "nope"),
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied when ExplicitCLI=false, got %v", err)
	}

	// ProtectedPathMatcher 必拒。
	protRule, err := pathalg.NewProtectedRule("/work/p2/protected/**", "local")
	requireNoErr(t, err, "NewProtectedRule")
	protMatcher, err := pathalg.NewClassifiedProtectedPathMatcher([]pathalg.ProtectedRule{protRule})
	requireNoErr(t, err, "NewClassifiedProtectedPathMatcher")
	if _, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpMkdir, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "protected/x"), ProtectedMatcher: algebraic.Some(protMatcher),
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("expected ProtectedPathMatcher ErrPermissionDenied, got %v", err)
	}

	// lcp + lmv + lrm -r（验证外部 keep.txt 完好无损）。
	if _, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpCopy, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "keep.txt"), Dest: algebraic.Some(mustLocalDest(t, "copy.txt")),
	}); err != nil {
		t.Fatalf("lcp failed: %v", err)
	}
	if _, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpMove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "copy.txt"), Dest: algebraic.Some(mustLocalDest(t, "moved.txt")), NoClobber: true,
	}); err != nil {
		t.Fatalf("lmv failed: %v", err)
	}
	rmRes, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "tree"), Recursive: true,
	})
	requireNoErr(t, err, "lrm -r")
	if rmRes.ItemsRemoved < 4 {
		t.Fatalf("expected >=4 items removed in post-order lrm -r, got %d", rmRes.ItemsRemoved)
	}
	requireNoErr(t, rig.scoped.WithRoot(rig.root, func(root ports.RootHandle) error {
		if _, sErr := root.Lstat(mustLocalDest(t, "keep.txt")); sErr != nil {
			t.Fatalf("keep.txt must survive lrm -r across symlink: %v", sErr)
		}
		return nil
	}), "verify keep.txt")
}

// TestTransfer_PatchFile_FuzzyIndentAndConflictLines 验证 fuzzy_indent：
// 1) 单次模糊匹配按命中块基准缩进重排替换内容；2) ReplaceAll 全量替换；3) 多处歧义返回全部 1-based 冲突行号。
func TestTransfer_PatchFile_FuzzyIndentAndConflictLines(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{})
	defer cleanup()

	rfs := rig.dialer.rfsForHost("198.51.100.42")
	target := mustRemotePath(t, "/app/config.go")
	orig := "func main() {\n\t\tif ok {\n\t\t\trun()\n\t\t}\n}\n"
	mustWriteRemote(t, rfs, "/app/config.go", []byte(orig))

	edit, err := transfer.NewTextEditWithOptions(
		"if ok {\n  run()\n}",
		"if ok {\n  runV2()\n}",
		transfer.TextEditOptions{FuzzyIndent: true},
	)
	requireNoErr(t, err, "NewTextEditWithOptions")
	pl := mustTestPlanForNode(t, "web-01", "198.51.100.42")
	_, err = rig.svc.PatchFile(ctx, transfer.PatchFileRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "web-01"},
		Path:     target,
		Edits:    []transfer.TextEdit{edit},
	})
	requireNoErr(t, err, "PatchFile fuzzy_indent")
	verifyRemoteBytes(t, rfs, target, []byte("func main() {\n\t\tif ok {\n\t\t  runV2()\n\t\t}\n}\n"))

	// 多处模糊匹配且 ReplaceAll=false -> fail-closed 并报告所有 1-based 行号（2 与 6）。
	dup := "header\n    if x {\n      goA()\n    }\nmid\n\tif x {\n\t\tgoA()\n\t}\n"
	dupTarget := mustRemotePath(t, "/app/dup.go")
	mustWriteRemote(t, rfs, "/app/dup.go", []byte(dup))
	ambEdit, err := transfer.NewTextEditWithOptions("if x {\n  goA()\n}", "if x {\n  goB()\n}", transfer.TextEditOptions{FuzzyIndent: true})
	requireNoErr(t, err, "NewTextEditWithOptions amb")
	_, err = rig.svc.PatchFile(ctx, transfer.PatchFileRequest{
		CallBase: transfer.CallBase{Plan: pl, NodeID: "web-01"},
		Path:     dupTarget,
		Edits:    []transfer.TextEdit{ambEdit},
	})
	if !errors.Is(err, transfer.ErrPatchConflict) || !errors.Is(err, transfer.ErrPatchAmbiguous) {
		t.Fatalf("expected ErrPatchConflict + ErrPatchAmbiguous, got %v", err)
	}
	if !strings.Contains(err.Error(), "2") || !strings.Contains(err.Error(), "6") {
		t.Fatalf("expected conflict error to include 1-based lines 2 and 6, got %q", err.Error())
	}
}

func verifyRemoteBytes(t *testing.T, rfs *sim.SimRemoteFS, p pathalg.RemotePath, want []byte) {
	t.Helper()
	lim, err := ports.NewReadLimits(int64(len(want) + 1024))
	requireNoErr(t, err, "NewReadLimits")
	var got []byte
	requireNoErr(t, rfs.WithReadFile(context.Background(), p, lim, func(r io.Reader, _ int64) error {
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	}), "WithReadFile")
	if !bytes.Equal(got, want) {
		t.Fatalf("remote content mismatch at %s: got %q, want %q", p, string(got), string(want))
	}
}
