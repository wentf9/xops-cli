package transfer_test

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyDialectProbe struct {
	dialect      execution.LaunchDialect
	dialectCalls atomic.Int32
	fullCalls    atomic.Int32
}

func (p *spyDialectProbe) ProbeShell(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	p.fullCalls.Add(1)
	return ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: p.dialect, Interpreter: execution.InterpreterServer, OSFamily: "freebsd", ProbeStage: 2,
	})
}

func (p *spyDialectProbe) ProbeDialect(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	p.dialectCalls.Add(1)
	return ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: p.dialect, Interpreter: execution.InterpreterServer, OSFamily: "freebsd", ProbeStage: 1,
	})
}

type recordingPrivRFS struct {
	rfs     ports.RemoteFSPort
	mu      sync.Mutex
	seenReq []ports.PrivilegeStreamRequest
}

//xops:syncclosure
func (p *recordingPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	_ ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	_ *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	p.mu.Lock()
	p.seenReq = append(p.seenReq, req)
	p.mu.Unlock()
	return fn(ctx, p.rfs)
}

func (p *recordingPrivRFS) OpenPrivilegedRemoteFS(
	_ context.Context,
	_ ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	_ *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	p.mu.Lock()
	p.seenReq = append(p.seenReq, req)
	p.mu.Unlock()
	return p.rfs, nil
}

type probeCmdDialer struct {
	inner       *sim.SimDialer
	probeOutput string
	probeCalls  atomic.Int32
}

func (d *probeCmdDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &probeCmdConn{TransportConn: c, probeOutput: d.probeOutput, probeCalls: &d.probeCalls}, nil
}

type probeCmdConn struct {
	ports.TransportConn
	probeOutput string
	probeCalls  *atomic.Int32
}

func (c *probeCmdConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &probeCmdSess{probeOutput: c.probeOutput, probeCalls: c.probeCalls}, nil
}

type probeCmdSess struct {
	probeOutput string
	probeCalls  *atomic.Int32
}

func (s *probeCmdSess) StdinPipe() (io.WriteCloser, error) { return nil, ports.ErrUnsupported }
func (s *probeCmdSess) StdoutPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (s *probeCmdSess) StderrPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (s *probeCmdSess) Start(_ context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
		s.probeCalls.Add(1)
		if streams.Stdout != nil {
			_, _ = io.WriteString(streams.Stdout, s.probeOutput)
		}
	}
	return nil
}
func (s *probeCmdSess) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (s *probeCmdSess) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (s *probeCmdSess) Signal(context.Context, string) error                { return nil }
func (s *probeCmdSess) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}
func (s *probeCmdSess) Close() error { return nil }

func TestTransfer_SFTPAutoProbeDoasNoPassAndOuterDialectStage1(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261206)
	rfs := sim.NewSimRemoteFS(clk)
	filePath, _ := pathalg.ParseRemotePath("/etc/motd")
	dirPath, _ := pathalg.ParseRemotePath("/etc")
	requireNoErr(t, rfs.MkdirAll(ctx, dirPath, 0o755), "MkdirAll")
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, err := rfs.WriteFileAtomic(ctx, filePath, wSpec, strings.NewReader("hello-doas"))
	requireNoErr(t, err, "WriteFileAtomic")

	dialer := &probeCmdDialer{inner: sim.NewSimDialer(clk, rng.Fork()), probeOutput: "XOPS_PRIV=doas_nopass\n"}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	requireNoErr(t, err, "NewPool")
	defer func() { _ = p.Close() }()

	cluster := sim.NewSimAuditCluster()
	auditSink, err := cluster.NewSinkFromEntropy(rng.Fork())
	requireNoErr(t, err, "NewSinkFromEntropy")
	defer func() { _ = auditSink.Close() }()
	gp, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: gp, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	requireNoErr(t, err, "NewGate")

	probeSpy := &spyDialectProbe{dialect: execution.DialectCsh}
	privSpy := &recordingPrivRFS{rfs: rfs}
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng.Fork(),
		PrivilegedRemoteFS: privSpy, ShellProbe: probeSpy,
	})
	requireNoErr(t, err, "transfer.NewService")

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	cp := mustPlanWithHostAuth(t, "bsd-node", "198.51.100.44", agentAuth, false)
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})

	res, err := svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{
			Plan:      cp,
			NodeID:    "bsd-node",
			Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(autoPol)},
		},
		Path: filePath,
	})
	requireNoErr(t, err, "ReadFile(auto -> doas -n)")
	if string(res.Content) != "hello-doas" {
		t.Fatalf("unexpected content: %q", string(res.Content))
	}
	if probeSpy.dialectCalls.Load() != 1 || probeSpy.fullCalls.Load() != 0 {
		t.Fatalf("期望仅调用 1 次 Stage-1 ProbeDialect（0 次 Stage-2 ProbeShell），实际 dialect=%d full=%d",
			probeSpy.dialectCalls.Load(), probeSpy.fullCalls.Load())
	}
	if dialer.probeCalls.Load() != 1 {
		t.Fatalf("期望执行 1 次 SFTP auto 探测，实际=%d", dialer.probeCalls.Load())
	}
	if len(privSpy.seenReq) != 1 {
		t.Fatalf("期望 1 次 WithPrivilegedRemoteFS 调用，实际=%d", len(privSpy.seenReq))
	}
	got := privSpy.seenReq[0]
	if got.Method() != ports.PrivilegeMethodDoas || !got.NonInteractive() || got.OuterDialect() != execution.DialectCsh {
		t.Fatalf("SFTP auto 探测结果未正确写入 PrivilegeStreamRequest: method=%v ni=%v dialect=%v",
			got.Method(), got.NonInteractive(), got.OuterDialect())
	}
}
