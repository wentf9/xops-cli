package automation_test

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.DialerPort    = (*scriptInspectDialer)(nil)
	_ ports.TransportConn = (*scriptInspectConn)(nil)
	_ ports.RemoteSession = (*scriptInspectSession)(nil)
)

type scriptStartObservation struct {
	nodeID      string
	cmd         execution.CommandPlan
	stdinWasNil bool
	payload     string
}

type scriptInspectDialer struct {
	mu           sync.Mutex
	observations []scriptStartObservation
}

func (d *scriptInspectDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	return &scriptInspectConn{dialer: d, nodeID: hop.NodeID(), dig: dig, ep: hop.Endpoint()}, nil
}

func (d *scriptInspectDialer) snapshot() []scriptStartObservation {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.observations)
}

type scriptInspectConn struct {
	dialer *scriptInspectDialer
	nodeID string
	dig    plan.HopDigest
	ep     netaddr.Endpoint
}

func (c *scriptInspectConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *scriptInspectConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *scriptInspectConn) IsAlive() bool                       { return true }
func (c *scriptInspectConn) SendKeepalive(context.Context) error { return nil }
func (c *scriptInspectConn) Close() error                        { return nil }
func (c *scriptInspectConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}
func (c *scriptInspectConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &scriptInspectSession{dialer: c.dialer, nodeID: c.nodeID}, nil
}

// scriptInspectSession 直接观测 batch_lease 传入 Start 的 ports.ExecStreams.Stdin，确保严格为 nil。
type scriptInspectSession struct {
	dialer *scriptInspectDialer
	nodeID string
}

func (*scriptInspectSession) StdinPipe() (io.WriteCloser, error) { return nil, ports.ErrUnsupported }
func (*scriptInspectSession) StdoutPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (*scriptInspectSession) StderrPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (*scriptInspectSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (*scriptInspectSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*scriptInspectSession) Signal(context.Context, string) error                { return nil }
func (*scriptInspectSession) Close() error                                        { return nil }
func (s *scriptInspectSession) Start(_ context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	payload, hasScript := cmd.StdinPayload()
	s.dialer.mu.Lock()
	s.dialer.observations = append(s.dialer.observations, scriptStartObservation{
		nodeID:      s.nodeID,
		cmd:         cmd,
		stdinWasNil: streams.Stdin == nil,
		payload:     payload,
	})
	s.dialer.mu.Unlock()
	if hasScript && streams.Stdin != nil {
		return ports.ErrInvalidArgument
	}
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, "ran:"+s.nodeID)
	}
	return nil
}
func (*scriptInspectSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func makeBatchScriptWithArgv(t *testing.T, body string, argv ...string) execution.CommandPlan {
	t.Helper()
	prof, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	mustOK(t, err, "POSIXLaunchProfile bash")
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: body,
		Argv:    argv,
	})
	mustOK(t, err, "NewCommandPlan script")
	return cmd
}

func makeTargetNodeWithProfile(t *testing.T, name, host string, prof execution.LaunchProfile) automation.TargetNode {
	t.Helper()
	base := makeTargetNode(t, name, host)
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID:         base.NodeID(),
		Plan:           base.Plan(),
		DefaultProfile: algebraic.Some(prof),
	})
	mustOK(t, err, "NewTargetNode with DefaultProfile")
	return tn
}

// TestBatchLease_PlanKindScriptPassesNilStreamsStdinAndSinglePayload 验证 R-B1：
// 1) batch_lease 执行 BatchExec 与 Playbook StepScript 时，传给 RemoteSession.Start 的 streams.Stdin 恒为 nil；
// 2) scriptedSession.Start 唯一消费 cmd.StdinPayload() 且拒绝非空 streams.Stdin，杜绝双发脚本正文。
func TestBatchLease_PlanKindScriptPassesNilStreamsStdinAndSinglePayload(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. 直接验证 scriptedSession.Start 消费 cmd.StdinPayload() 一次并严格拒绝非空 streams.Stdin。
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	scriptCmd := makeBatchScriptWithArgv(t, "echo \"$1\"\n", "once-only")
	wantPayload, _ := scriptCmd.StdinPayload()

	var capturedStdinMu sync.Mutex
	capturedStdin := make(map[string]string)
	rig.dialer.onCmd = func(_ context.Context, nodeID string, _ execution.CommandPlan, stdin []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		capturedStdinMu.Lock()
		capturedStdin[nodeID] = string(stdin)
		capturedStdinMu.Unlock()
		_, _ = io.WriteString(stdout, "ok")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	targets := []automation.TargetNode{
		makeTargetNode(t, "app-1", "10.30.0.1:22"),
		makeTargetNode(t, "app-2", "10.30.0.2:22"),
	}
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: scriptCmd, Concurrency: 2,
	})
	mustOK(t, err, "BatchExec script via scriptedDialer")
	if rep.SucceededCount() != 2 {
		t.Fatalf("期望 2 节点成功，实际=%d", rep.SucceededCount())
	}
	for _, id := range []string{"app-1", "app-2"} {
		if got := capturedStdin[id]; got != wantPayload {
			t.Fatalf("节点 %s 收到脚本文本异常（不得为空或双发）: got=%q want=%q", id, got, wantPayload)
		}
	}

	// 校验 scriptedSession.Start 对非空 streams.Stdin 严格失败关闭。
	hop0, _ := targets[0].Plan().Target()
	dig0, _ := targets[0].Plan().HopDigestAt(0)
	rawConn, err := rig.dialer.DialHop(ctx, hop0, dig0, nil)
	mustOK(t, err, "DialHop")
	rawSess, err := rawConn.OpenSession(ctx)
	mustOK(t, err, "OpenSession")
	if err := rawSess.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader(wantPayload)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("scriptedSession.Start 遇非空 streams.Stdin 期望 ErrInvalidArgument，实际=%v", err)
	}
	_ = rawSess.Close()
	_ = rawConn.Close()

	// 2. 用专用观测拨号器分别验证 BatchExec 与 Playbook StepScript 经 batch_lease 传给 Start 的 streams.Stdin 恒为 nil。
	assertBatchLeaseNilStdinForBatchAndPlaybook(t, ctx, rig, targets, scriptCmd, wantPayload)
}

func assertBatchLeaseNilStdinForBatchAndPlaybook(
	t *testing.T,
	ctx context.Context,
	rig *autoRig,
	targets []automation.TargetNode,
	scriptCmd execution.CommandPlan,
	wantPayload string,
) {
	t.Helper()
	spyDialer := &scriptInspectDialer{}
	spyPool, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: spyDialer, Clock: rig.clock, Entropy: rig.rng, Bus: rig.bus})
	mustOK(t, err, "NewPool spy")
	defer func() { _ = spyPool.Close() }()

	spySvc, err := automation.NewService(automation.ServiceConfig{
		Gate: rig.gate, Pool: spyPool, Clock: rig.clock, Entropy: rig.rng, SystemBus: rig.bus,
		ScopedFS: rig.scopedFS, OperatorReadFS: rig.opReadFS,
	})
	mustOK(t, err, "NewService spy")

	rep, err := spySvc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: targets, Command: scriptCmd, Concurrency: 2,
	})
	mustOK(t, err, "spy BatchExec script")
	if rep.SucceededCount() != 2 {
		t.Fatalf("spy BatchExec 期望成功 2 节点，实际=%d", rep.SucceededCount())
	}

	// 同路径覆盖 Playbook StepScript。
	scSrc, err := pathalg.ParseLocalSourcePath("/ops/batch-nil-stdin.sh")
	mustOK(t, err, "ParseLocalSourcePath")
	mustOK(t, rig.opReadFS.PutFile(scSrc, []byte("echo pb-script\n")), "PutFile script")
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{Source: scSrc, Args: []string{"arg1"}})
	mustOK(t, err, "NewStepScript")
	pb := mustPlaybookFromSteps(t, "pb-nil-stdin", playbook.OnErrorFailFast, nil, mustStep(t, "s1", scAct))
	pbRes, err := spySvc.RunPlaybook(ctx, automation.PlaybookRequest{
		Playbook: pb, Targets: targets[:1],
	})
	mustOK(t, err, "spy RunPlaybook StepScript")
	if !pbRes.IsValid() || pbRes.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("spy RunPlaybook 期望成功变更，实际=%v", pbRes.Report().Status())
	}

	obs := spyDialer.snapshot()
	if len(obs) != 3 {
		t.Fatalf("期望观测 3 次脚本 Start（BatchExec 2 + Playbook 1），实际=%d", len(obs))
	}
	for i, o := range obs {
		if !o.stdinWasNil {
			t.Fatalf("观测 #%d (%s): batch_lease 传入 Start 的 streams.Stdin 必须为 nil", i, o.nodeID)
		}
		if o.cmd.Kind() != execution.PlanKindScript {
			t.Fatalf("观测 #%d (%s): 期望 PlanKindScript，实际=%s", i, o.nodeID, o.cmd.Kind())
		}
	}
	if obs[0].payload != wantPayload || obs[1].payload != wantPayload {
		t.Fatalf("BatchExec 脚本文本失配: obs0=%q obs1=%q want=%q", obs[0].payload, obs[1].payload, wantPayload)
	}
}

// TestBatchExec_ScriptOuterDialectReprojectionAndCmdNodeFailClosed 验证 R-M6 批量端到端：
// 异构节点舰队执行 PlanKindScript + Argv 时：
// 1) csh/fish 节点自动重投影外层方言并保留解释器与 Argv，按目标外层方言安全转义；
// 2) 不兼容的 cmd 节点在打开会话前 fail-closed 返回 ErrUnsupportedExecutionCombination；
// 3) Global DefaultExecution 在节点未配置 DefaultProfile 时自动生效。
func TestBatchExec_ScriptOuterDialectReprojectionAndCmdNodeFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cshProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "cshProf")
	fishProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "fishProf")
	cmdProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCmd), Interpreter: execution.InterpreterCmd, Login: execution.LoginModeInherit,
	})
	mustOK(t, err, "cmdProf")

	rig := newAutoRig(t, autoRigOpts{defaultExecution: algebraic.Some(fishProf)})
	defer rig.close()

	var seenMu sync.Mutex
	seenCmds := make(map[string]execution.CommandPlan)
	rig.dialer.onCmd = func(_ context.Context, nodeID string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		seenMu.Lock()
		seenCmds[nodeID] = cmd
		seenMu.Unlock()
		_, _ = io.WriteString(stdout, "ok")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	nCsh := makeTargetNodeWithProfile(t, "node-csh", "10.31.0.1:22", cshProf)
	nFish := makeTargetNodeWithProfile(t, "node-fish", "10.31.0.2:22", fishProf)
	nGlobal := makeTargetNode(t, "node-global", "10.31.0.3:22")
	nCmd := makeTargetNodeWithProfile(t, "node-cmd", "10.31.0.4:22", cmdProf)

	scriptCmd := makeBatchScriptWithArgv(t, "echo \"$1\" \"$2\" \"$3\"\n", "hi!", `a\b`, "x'y")
	rep, err := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets: []automation.TargetNode{nCsh, nFish, nGlobal, nCmd}, Command: scriptCmd, Concurrency: 4,
	})
	if err == nil {
		t.Fatal("包含不兼容 cmd 节点的批量脚本执行应返回聚合失败错误")
	}
	if rep.SucceededCount() != 3 || rep.NotStartedCount() != 1 {
		t.Fatalf("期望 3 成功 + 1 NotStarted，实际 ok=%d notStarted=%d fail=%d", rep.SucceededCount(), rep.NotStartedCount(), rep.FailedCount())
	}

	assertNodeRenderedScript(t, seenCmds["node-csh"], execution.DialectCsh, `bash -s -- 'hi\!' 'a\b' 'x'\''y'`)
	assertNodeRenderedScript(t, seenCmds["node-fish"], execution.DialectFish, `bash -s -- 'hi!' 'a\\b' 'x\'y'`)
	assertNodeRenderedScript(t, seenCmds["node-global"], execution.DialectFish, `bash -s -- 'hi!' 'a\\b' 'x\'y'`)

	if _, touched := seenCmds["node-cmd"]; touched {
		t.Fatal("不兼容 cmd 节点在验证失败关闭前严禁打开会话或执行脚本")
	}
	var cmdNodeFound bool
	for _, r := range rep.Results() {
		if r.NodeID().String() == "node-cmd" {
			cmdNodeFound = true
			if !errors.Is(r.Err(), execution.ErrUnsupportedExecutionCombination) {
				t.Fatalf("node-cmd 错误期望 ErrUnsupportedExecutionCombination，实际=%v", r.Err())
			}
		}
	}
	if !cmdNodeFound {
		t.Fatal("结果集中缺失 node-cmd 记录")
	}
}

func assertNodeRenderedScript(t *testing.T, cmd execution.CommandPlan, wantDialect execution.LaunchDialect, wantRendered string) {
	t.Helper()
	if !cmd.IsValid() {
		t.Fatalf("期望捕获到有效 CommandPlan（方言 %s）", wantDialect)
	}
	if cmd.Profile().Dialect() != wantDialect || cmd.Profile().Interpreter() != execution.InterpreterBash {
		t.Fatalf("节点脚本 Profile 失配: got=%+v wantDialect=%s", cmd.Profile(), wantDialect)
	}
	gotRendered, err := cmd.RenderCommand()
	if err != nil {
		t.Fatalf("RenderCommand: %v", err)
	}
	if gotRendered != wantRendered {
		t.Fatalf("RenderCommand(%s) 失配:\ngot:  %s\nwant: %s", wantDialect, gotRendered, wantRendered)
	}
}
