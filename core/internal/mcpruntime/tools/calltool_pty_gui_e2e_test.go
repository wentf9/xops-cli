package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type fakePTYBackend struct {
	mu          sync.Mutex
	rng         *sim.SeededRand
	nextGen     uint64
	statuses    map[string]wirecodec.PTYStatusSnap
	inspectErrs map[string]error
	readFn      func(context.Context, ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error)
	onOpen      func(plan.ManagedHandle[plan.KindPTY])
	onInspect   func(plan.ManagedHandle[plan.KindPTY])
	writeCalls  atomic.Int32
	closeCalls  atomic.Int32
}

func (f *fakePTYBackend) OpenPTY(_ context.Context, req ucsess.OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	f.mu.Lock()
	f.nextGen++
	h := mustBuildFakePTYHandle(f.rng, f.nextGen)
	term := req.Term
	if term == "" {
		term = "xterm-256color"
	}
	sz, _ := ports.NewTerminalSize(80, 24)
	if reqSz, ok := req.Size.Get(); ok {
		sz = reqSz
	}
	f.statuses[h.String()] = wirecodec.PTYStatusSnap{Active: true, Term: term, Size: sz}
	hook := f.onOpen
	f.mu.Unlock()
	if hook != nil {
		hook(h)
	}
	return h, nil
}

func (f *fakePTYBackend) ReadPTY(ctx context.Context, req ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
	f.mu.Lock()
	fn := f.readFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return wirecodec.PTYReadSnap{}, nil
}

func (f *fakePTYBackend) WritePTY(_ context.Context, _ plan.ManagedHandle[plan.KindPTY], data []byte) (int, error) {
	f.writeCalls.Add(1)
	return len(data), nil
}

func (f *fakePTYBackend) ResizePTY(_ context.Context, h plan.ManagedHandle[plan.KindPTY], sz ports.TerminalSize) error {
	f.mu.Lock()
	st := f.statuses[h.String()]
	st.Size = sz
	f.statuses[h.String()] = st
	f.mu.Unlock()
	return nil
}

func (f *fakePTYBackend) SignalPTY(context.Context, plan.ManagedHandle[plan.KindPTY], string) error {
	return nil
}

func (f *fakePTYBackend) InspectPTY(_ context.Context, h plan.ManagedHandle[plan.KindPTY]) (wirecodec.PTYStatusSnap, error) {
	f.mu.Lock()
	hook, err := f.onInspect, f.inspectErrs[h.String()]
	st, ok := f.statuses[h.String()]
	f.mu.Unlock()
	if hook != nil {
		hook(h)
	}
	if err != nil {
		return wirecodec.PTYStatusSnap{}, err
	}
	if !ok {
		return wirecodec.PTYStatusSnap{}, ucsess.ErrHandleNotFound
	}
	return st, nil
}

func (f *fakePTYBackend) ClosePTY(_ context.Context, h plan.ManagedHandle[plan.KindPTY]) error {
	f.closeCalls.Add(1)
	f.mu.Lock()
	delete(f.statuses, h.String())
	f.mu.Unlock()
	return nil
}

func mustBuildFakePTYHandle(rng *sim.SeededRand, gen uint64) plan.ManagedHandle[plan.KindPTY] {
	hid, _ := plan.NewHandleIDFrom(rng.Fork())
	rawDig := security.DigestBytes([]byte("plan-pty-e2e"))
	pDig, _ := plan.ParsePlanDigest(rawDig.String())
	bind, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapExecute](),
		Tool:       protocol.ToolNameTerminalSession, Action: "pty_open", NodeID: "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	h, _ := plan.NewManagedHandle[plan.KindPTY](hid, gen, pDig, bind)
	return h
}

type fakeGUIBackend struct {
	mu         sync.Mutex
	rng        *sim.SeededRand
	nextGen    uint64
	openCalls  atomic.Int32
	closeCalls atomic.Int32
	closeErr   error
}

func (f *fakeGUIBackend) OpenGUISession(_ context.Context, req ucobs.OpenGUISessionRequest) (wirecodec.GUISessionOpenSnap, error) {
	f.openCalls.Add(1)
	f.mu.Lock()
	f.nextGen++
	gen := f.nextGen
	hid, _ := plan.NewHandleIDFrom(f.rng.Fork())
	f.mu.Unlock()
	rawDig := security.DigestBytes([]byte("plan-gui-e2e"))
	pDig, _ := plan.ParsePlanDigest(rawDig.String())
	bind, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTunnel](),
		Tool:       protocol.ToolNameGUI, Action: "gui_session_open", NodeID: "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	h, _ := plan.NewManagedHandle[plan.KindTunnel](hid, gen, pDig, bind)
	return wirecodec.GUISessionOpenSnap{
		Handle: h, Kind: req.Spec.Kind, DisplayNum: req.Spec.DisplayNum,
		BoundAddr:    fmt.Sprintf("127.0.0.1:%d", 5900+req.Spec.DisplayNum),
		RemoteTarget: fmt.Sprintf("127.0.0.1:%d", 5900+req.Spec.DisplayNum),
	}, nil
}

func (f *fakeGUIBackend) InspectGUISession(_ context.Context, _ plan.ManagedHandle[plan.KindTunnel]) (wirecodec.GUISessionStatusSnap, error) {
	return wirecodec.GUISessionStatusSnap{Active: true, Kind: ucobs.GUISessionVNC, DisplayNum: 1}, nil
}

func (f *fakeGUIBackend) CloseGUISession(_ context.Context, _ plan.ManagedHandle[plan.KindTunnel]) error {
	f.closeCalls.Add(1)
	f.mu.Lock()
	err := f.closeErr
	f.mu.Unlock()
	return err
}

type callToolRig struct {
	clk        *sim.SimClock
	rng        *sim.SeededRand
	bus        *events.SystemBus
	auditClust *sim.SimAuditCluster
	auditSink  *sim.SimAuditSink
	g          *gate.Gate
	pty        *fakePTYBackend
	gui        *fakeGUIBackend
	reg        *Registry
}

func newCallToolRig(t *testing.T) *callToolRig {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612059)
	bus, _ := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 32})
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})

	hID, _ := inventory.ParseHostID("h-n1")
	ep, _ := netaddr.ParseEndpoint("10.50.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	iID, _ := inventory.ParseIdentityID("id-ops")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: u, Auth: auth})
	nID, _ := inventory.ParseNodeID("n1")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(),
	})
	graph, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
	})
	store, _ := sim.NewSimInventoryStore(graph)
	inv, _ := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: inv, Clock: clk, SystemBus: bus})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	pty := &fakePTYBackend{rng: rng.Fork(), statuses: make(map[string]wirecodec.PTYStatusSnap), inspectErrs: make(map[string]error)}
	gui := &fakeGUIBackend{rng: rng.Fork()}
	reg.ptyOps = pty
	reg.guiOps = gui
	t.Cleanup(func() {
		reg.CloseEphemeralHandles(context.Background())
		bus.Close()
		_ = auditSink.Close()
	})
	return &callToolRig{clk: clk, rng: rng, bus: bus, auditClust: auditClust, auditSink: auditSink, g: g, pty: pty, gui: gui, reg: reg}
}

func triggerRigHalt(t *testing.T, rig *callToolRig) {
	t.Helper()
	rig.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			rig.auditClust.SetENOSPC(true)
		}
	})
	binding, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](), Tool: "test", Action: "halt", NodeID: "n1",
	})
	gReq, _ := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding: binding, Risk: security.RiskSafe, ScopeSummary: "trigger halt",
	})
	_ = gate.WithAuthorized[security.CapInspect](context.Background(), rig.g, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return nil
	})
	rig.auditSink.SetBoundaryHook(nil)
	rig.auditClust.SetENOSPC(false)
	if !rig.g.IsHalted() {
		t.Fatal("前置条件失败：未触发 Gate Halted")
	}
}

func TestCallTool_PTY_ListWriteWaitMSAndOpenRollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newCallToolRig(t)

	tok1 := mustOpenPTYViaCallTool(t, ctx, rig, `{"action":"open","target":"n1","cols":100,"rows":30}`)
	tok2 := mustOpenPTYViaCallTool(t, ctx, rig, `{"action":"open","target":"n1"}`)
	assertPTYListCount(t, ctx, rig, 2)

	rig.pty.mu.Lock()
	rig.pty.inspectErrs[tok2] = ucsess.ErrHandleNotFound
	rig.pty.mu.Unlock()
	assertPTYListCount(t, ctx, rig, 1)
	rig.reg.mu.Lock()
	_, stillTracked := rig.reg.ptyHandles[tok2]
	_, stillMeta := rig.reg.ptyMeta[tok2]
	rig.reg.mu.Unlock()
	if stillTracked || stillMeta {
		t.Fatalf("list 必须剔除失效句柄与元数据: tracked=%v meta=%v", stillTracked, stillMeta)
	}

	assertPTYWriteWaitMSViaCallTool(t, ctx, rig, tok1)

	assertPTYOpenRollbackOnCloseAndHalt(t, ctx)
}

func mustOpenPTYViaCallTool(t *testing.T, ctx context.Context, rig *callToolRig, payload string) string {
	t.Helper()
	res, code, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(payload), nil)
	if err != nil || code != 0 || res.IsError {
		t.Fatalf("open PTY 失败: code=%d isErr=%v err=%v", code, res.IsError, err)
	}
	return decodeToolResultMap(t, res)["handle_token"].(string)
}

func assertPTYListCount(t *testing.T, ctx context.Context, rig *callToolRig, want int) {
	t.Helper()
	res, code, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"list"}`), nil)
	if err != nil || code != 0 || res.IsError {
		t.Fatalf("list PTY 失败: code=%d isErr=%v err=%v", code, res.IsError, err)
	}
	sessions := decodeToolResultMap(t, res)["sessions"].([]any)
	if len(sessions) != want {
		t.Fatalf("list PTY 数量失配: got=%d want=%d (%+v)", len(sessions), want, sessions)
	}
}

func assertPTYWriteWaitMSViaCallTool(t *testing.T, ctx context.Context, rig *callToolRig, tok string) {
	t.Helper()
	_, _, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"echo 1\n","wait_ms":0}`), nil)
	if !errors.Is(err, protocol.ErrInvalidParams) || rig.pty.writeCalls.Load() != 0 {
		t.Fatalf("非法 wait_ms=0 须写前拒绝: err=%v writeCalls=%d", err, rig.pty.writeCalls.Load())
	}
	resOnly, _, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"pwd\n"}`), nil)
	if err != nil {
		t.Fatalf("write-only 失败: %v", err)
	}
	onlyMap := decodeToolResultMap(t, resOnly)
	if len(onlyMap) != 1 || onlyMap["bytes_written"] != float64(4) {
		t.Fatalf("write-only 响应失配: %+v", onlyMap)
	}
	setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("\x1b[32mhello\x1b[0m\r\n"), EOF: false, DroppedBytes: 2},
	})
	resWR, _, err := rig.reg.CallTool(
		ctx,
		protocol.ToolNameTerminalSession,
		jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"echo hello\n","wait_ms":200,"idle_ms":10,"strip_ansi":true}`),
		nil,
	)
	if err != nil {
		t.Fatalf("write+wait_ms happy 失败: %v", err)
	}
	wrMap := decodeToolResultMap(t, resWR)
	if wrMap["bytes_written"] != float64(11) || wrMap["data"] != "hello\r\n" || wrMap["dropped_bytes"] != float64(2) {
		t.Fatalf("write+wait_ms happy 失配: %+v", wrMap)
	}
	rig.pty.mu.Lock()
	rig.pty.readFn = func(rCtx context.Context, _ ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		<-rCtx.Done()
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}
	rig.pty.mu.Unlock()
	resTO, _, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"sleep 5\n","wait_ms":5}`), nil)
	if err != nil {
		t.Fatalf("write+wait_ms timeout 期望无错，实际=%v", err)
	}
	toMap := decodeToolResultMap(t, resTO)
	if toMap["bytes_written"] != float64(8) || toMap["timed_out"] != true || toMap["data"] != "" {
		t.Fatalf("write+wait_ms timeout 失配: %+v", toMap)
	}
}

func assertPTYOpenRollbackOnCloseAndHalt(t *testing.T, ctx context.Context) {
	t.Helper()
	rClose := newCallToolRig(t)
	rClose.pty.onOpen = func(plan.ManagedHandle[plan.KindPTY]) {
		rClose.reg.CloseEphemeralHandles(ctx)
	}
	_, _, err := rClose.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"open","target":"n1"}`), nil)
	if !errors.Is(err, ports.ErrClosed) || rClose.pty.closeCalls.Load() != 1 {
		t.Fatalf("ptyOpen 并发关闭期望 ErrClosed+ClosePTY 回滚，实际 err=%v closeCalls=%d", err, rClose.pty.closeCalls.Load())
	}
	rClose.reg.mu.Lock()
	remH, remM := len(rClose.reg.ptyHandles), len(rClose.reg.ptyMeta)
	rClose.reg.mu.Unlock()
	if remH != 0 || remM != 0 {
		t.Fatalf("回滚后不得残留句柄或元数据: handles=%d meta=%d", remH, remM)
	}

	rHalt := newCallToolRig(t)
	rHalt.pty.onInspect = func(plan.ManagedHandle[plan.KindPTY]) {
		triggerRigHalt(t, rHalt)
	}
	rHalt.pty.onOpen = func(h plan.ManagedHandle[plan.KindPTY]) {
		rHalt.pty.mu.Lock()
		rHalt.pty.inspectErrs[h.String()] = gate.ErrGateHalted
		rHalt.pty.mu.Unlock()
	}
	_, code, hErr := rHalt.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"open","target":"n1"}`), nil)
	if !errors.Is(hErr, gate.ErrGateHalted) || code != protocol.CodeGateHalted || rHalt.pty.closeCalls.Load() != 1 {
		t.Fatalf("ptyOpen BuildPTYMeta Halted 期望回滚+CodeGateHalted，实际 code=%d err=%v closeCalls=%d", code, hErr, rHalt.pty.closeCalls.Load())
	}
	if _, lErr := rHalt.reg.ptyList(ctx); !errors.Is(lErr, gate.ErrGateHalted) {
		t.Fatalf("Halted 下空 ptyList 必须 fail-closed 返 ErrGateHalted，实际=%v", lErr)
	}
}

func TestCallTool_GUI_TTLIdempotencyStaleCloseAndTailHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newCallToolRig(t)
	sub, _ := rig.bus.Subscribe()
	defer sub.Close()

	openPayload := jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"vnc","display_num":1,"request_id":"req-gui-e2e","ttl_seconds":30}`)
	res1, code1, err1 := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openPayload, nil)
	if err1 != nil || code1 != 0 || res1.IsError {
		t.Fatalf("open_session 1 失败: code=%d isErr=%v err=%v", code1, res1.IsError, err1)
	}
	m1 := decodeToolResultMap(t, res1)
	tok1 := m1["handle_token"].(string)
	if m1["request_id"] != "req-gui-e2e" || m1["expires_at"] == "" || rig.gui.openCalls.Load() != 1 {
		t.Fatalf("open_session 1 元数据失配: %+v openCalls=%d", m1, rig.gui.openCalls.Load())
	}
	res2, _, err2 := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openPayload, nil)
	if err2 != nil || decodeToolResultMap(t, res2)["handle_token"] != tok1 || rig.gui.openCalls.Load() != 1 {
		t.Fatalf("重复 request_id 期望命中缓存免重开: err=%v openCalls=%d", err2, rig.gui.openCalls.Load())
	}
	_, _, driftErr := rig.reg.CallTool(
		ctx,
		protocol.ToolNameGUI,
		jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"vnc","display_num":2,"request_id":"req-gui-e2e","ttl_seconds":30}`),
		nil,
	)
	assertErrWording(t, driftErr, protocol.ErrInvalidParams, "GUI session", "tunnel")
	if rig.gui.openCalls.Load() != 1 {
		t.Fatalf("漂移规格不得重开会话: openCalls=%d", rig.gui.openCalls.Load())
	}
	rig.clk.Advance(31 * time.Second)
	waitGUITTLExpiredDiagnostic(t, sub)
	assertGUITTLExpireAudited(t, rig.auditClust.Entries())
	if rig.gui.closeCalls.Load() != 1 {
		t.Fatalf("TTL 到期必须调用 CloseGUISession，实际 closeCalls=%d", rig.gui.closeCalls.Load())
	}
	_, _, closedErr := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openPayload, nil)
	assertErrWording(t, closedErr, ErrHandleNotFound, "GUI session", "tunnel")
	assertGUIClosePrunesStaleHandle(t, ctx, rig)
	assertHaltedBlocksCachedIdemListsAndCallToolTail(t, ctx)
}

func assertGUIClosePrunesStaleHandle(t *testing.T, ctx context.Context, rig *callToolRig) {
	t.Helper()
	res, _, err := rig.reg.CallTool(ctx, protocol.ToolNameGUI, jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"x11","display_num":2,"request_id":"req-gui-stale"}`), nil)
	if err != nil {
		t.Fatalf("open_session stale case: %v", err)
	}
	tok := decodeToolResultMap(t, res)["handle_token"].(string)
	rig.gui.mu.Lock()
	rig.gui.closeErr = ucsess.ErrHandleRevoked
	rig.gui.mu.Unlock()
	_, _, cErr := rig.reg.CallTool(ctx, protocol.ToolNameGUI, jsontext.Value(`{"action":"close_session","handle_token":"`+tok+`"}`), nil)
	if !errors.Is(cErr, ucsess.ErrHandleRevoked) {
		t.Fatalf("close_session 期望透传 ErrHandleRevoked，实际=%v", cErr)
	}
	rig.reg.mu.Lock()
	_, hasH := rig.reg.guiHandles[tok]
	_, hasM := rig.reg.guiMeta[tok]
	rig.reg.mu.Unlock()
	if hasH || hasM {
		t.Fatalf("close_session 陈旧句柄必须清理本地缓存: hasH=%v hasM=%v", hasH, hasM)
	}
	if _, _, _, iErr := rig.reg.acquireIdemSlotChecked(ctx, rig.reg.guiIdem, "req-gui-stale", "any"); !errors.Is(iErr, protocol.ErrInvalidParams) && !errors.Is(iErr, ErrHandleNotFound) {
		t.Fatalf("陈旧清理后 request_id 不得再活跃返回: %v", iErr)
	}
	rig.gui.mu.Lock()
	rig.gui.closeErr = nil
	rig.gui.mu.Unlock()
}

func assertHaltedBlocksCachedIdemListsAndCallToolTail(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newCallToolRig(t)
	openPayload := jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"vnc","display_num":3,"request_id":"req-gui-halt"}`)
	if _, _, err := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openPayload, nil); err != nil {
		t.Fatalf("open_session pre-halt: %v", err)
	}
	triggerRigHalt(t, rig)
	if _, err := rig.reg.guiOpenSession(ctx, guiArgs{
		Action: "open_session", Target: "n1", SessionKind: "vnc", DisplayNum: 3, RequestID: "req-gui-halt",
	}, algebraic.None[security.RiskLevel](), ports.DeniedApprovalPort()); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 后缓存 request_id 命中必须返 ErrGateHalted，实际=%v", err)
	}
	if _, err := rig.reg.guiListSessions(ctx); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 后空 guiListSessions 必须返 ErrGateHalted，实际=%v", err)
	}
	if _, err := rig.reg.tunnelList(ctx); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 后空 tunnelList 必须返 ErrGateHalted，实际=%v", err)
	}

	rigTail := newCallToolRig(t)
	tok := mustOpenPTYViaCallTool(t, ctx, rigTail, `{"action":"open","target":"n1"}`)
	rigTail.pty.onInspect = func(plan.ManagedHandle[plan.KindPTY]) {
		triggerRigHalt(t, rigTail)
	}
	res, code, err := rigTail.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"inspect","handle_token":"`+tok+`"}`), nil)
	if !errors.Is(err, gate.ErrGateHalted) || code != protocol.CodeGateHalted || !res.IsError {
		t.Fatalf("CallTool 成功尾部遇 Halted 期望 CodeGateHalted+IsError，实际 code=%d isErr=%v err=%v", code, res.IsError, err)
	}
	rigTail.reg.mu.Lock()
	rem := len(rigTail.reg.ptyHandles)
	rigTail.reg.mu.Unlock()
	if rem != 0 {
		t.Fatalf("CallTool 尾部熔断必须清空追踪句柄，实际=%d", rem)
	}
}

func setQueuedFakePTYReads(pty *fakePTYBackend, snaps []wirecodec.PTYReadSnap) *atomic.Int32 {
	var calls atomic.Int32
	var qMu sync.Mutex
	queue := append([]wirecodec.PTYReadSnap(nil), snaps...)
	pty.mu.Lock()
	pty.readFn = func(rCtx context.Context, req ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		calls.Add(1)
		qMu.Lock()
		if len(queue) > 0 {
			snap := queue[0]
			queue = queue[1:]
			qMu.Unlock()
			if req.MaxBytes > 0 && len(snap.Data) > req.MaxBytes {
				snap.Data = snap.Data[:req.MaxBytes]
			}
			return snap, nil
		}
		qMu.Unlock()
		<-rCtx.Done()
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}
	pty.mu.Unlock()
	return &calls
}

func TestCallTool_PTY_IdleMSCoalescingAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newCallToolRig(t)
	tok := mustOpenPTYViaCallTool(t, ctx, rig, `{"action":"open","target":"n1"}`)

	assertPTYWriteDefaultAndZeroIdleMS(t, ctx, rig, tok)
	assertPTYReadIdleMSAndValidation(t, ctx, rig, tok)
	assertPTYCoalesceStopsOnCapAndEOF(t, ctx, rig, tok)
}

func assertPTYWriteDefaultAndZeroIdleMS(t *testing.T, ctx context.Context, rig *callToolRig, tok string) {
	t.Helper()
	callsDefault := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("echo hi"), DroppedBytes: 10},
		{Data: []byte("\r\nhi\r\n$ "), DroppedBytes: 10},
	})
	res, code, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"echo hi\n","wait_ms":300}`), nil)
	if err != nil || code != 0 || res.IsError {
		t.Fatalf("write(wait_ms) 默认收敛失败: code=%d isErr=%v err=%v", code, res.IsError, err)
	}
	m := decodeToolResultMap(t, res)
	if m["bytes_written"] != float64(8) || m["data"] != "echo hi\r\nhi\r\n$ " || m["dropped_bytes"] != float64(10) {
		t.Fatalf("write(wait_ms) 默认收敛聚合结果失配: %+v", m)
	}
	if _, hasTO := m["timed_out"]; hasTO {
		t.Fatalf("收敛聚合后不应设置 timed_out: %+v", m)
	}
	if callsDefault.Load() != 3 {
		t.Fatalf("默认收敛期望 3 次 ReadPTY（2 数据包 + 1 静默超时），实际=%d", callsDefault.Load())
	}

	callsZero := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("echo hi")},
		{Data: []byte("\r\nhi\r\n$ ")},
	})
	res0, code0, err0 := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"write","handle_token":"`+tok+`","data":"echo hi\n","wait_ms":300,"idle_ms":0}`), nil)
	if err0 != nil || code0 != 0 || res0.IsError {
		t.Fatalf("write(wait_ms, idle_ms=0) 失败: code=%d isErr=%v err=%v", code0, res0.IsError, err0)
	}
	m0 := decodeToolResultMap(t, res0)
	if m0["data"] != "echo hi" || callsZero.Load() != 1 {
		t.Fatalf("idle_ms=0 期望仅首包且 1 次 ReadPTY: data=%q calls=%d", m0["data"], callsZero.Load())
	}
}

func assertPTYReadIdleMSAndValidation(t *testing.T, ctx context.Context, rig *callToolRig, tok string) {
	t.Helper()
	callsReadCoal := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("echo hi")},
		{Data: []byte("\r\nhi\r\n$ ")},
	})
	resRC, _, errRC := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"read","handle_token":"`+tok+`","wait_ms":300,"idle_ms":15}`), nil)
	if errRC != nil {
		t.Fatalf("read(wait_ms, idle_ms) 失败: %v", errRC)
	}
	mRC := decodeToolResultMap(t, resRC)
	if mRC["data"] != "echo hi\r\nhi\r\n$ " || callsReadCoal.Load() != 3 {
		t.Fatalf("read(wait_ms, idle_ms) 收敛失配: map=%+v calls=%d", mRC, callsReadCoal.Load())
	}
	if _, hasTO := mRC["timed_out"]; hasTO {
		t.Fatalf("read 收敛聚合后不应设置 timed_out: %+v", mRC)
	}

	callsReadDefault := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("echo hi")},
		{Data: []byte("\r\nhi\r\n$ ")},
	})
	resRD, _, errRD := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"read","handle_token":"`+tok+`","wait_ms":300}`), nil)
	if errRD != nil {
		t.Fatalf("read(wait_ms) 默认失败: %v", errRD)
	}
	if decodeToolResultMap(t, resRD)["data"] != "echo hi" || callsReadDefault.Load() != 1 {
		t.Fatalf("read(wait_ms) 默认必须保持 idle_ms=0 单次返回: calls=%d", callsReadDefault.Load())
	}

	writesBefore := rig.pty.writeCalls.Load()
	badPayloads := []string{
		`{"action":"read","handle_token":"` + tok + `","idle_ms":50}`,
		`{"action":"write","handle_token":"` + tok + `","data":"echo x\n","idle_ms":50}`,
		`{"action":"read","handle_token":"` + tok + `","wait_ms":200,"idle_ms":-1}`,
		`{"action":"read","handle_token":"` + tok + `","wait_ms":200,"idle_ms":5001}`,
		`{"action":"read","handle_token":"` + tok + `","wait_ms":200,"idle_ms":50,"max_bytes":-1}`,
		`{"action":"write","handle_token":"` + tok + `","data":"echo x\n","wait_ms":200,"idle_ms":-1}`,
		`{"action":"write","handle_token":"` + tok + `","data":"echo x\n","wait_ms":200,"idle_ms":5001}`,
	}
	for _, p := range badPayloads {
		_, _, err := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(p), nil)
		if !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 idle_ms 入参 %s 期望 ErrInvalidParams，实际=%v", p, err)
		}
	}
	if rig.pty.writeCalls.Load() != writesBefore {
		t.Fatalf("非法 idle_ms 必须在 WritePTY 之前拒绝（零远端写入），before=%d after=%d", writesBefore, rig.pty.writeCalls.Load())
	}
}

func assertPTYCoalesceStopsOnCapAndEOF(t *testing.T, ctx context.Context, rig *callToolRig, tok string) {
	t.Helper()
	callsCap := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("abcd")},
		{Data: []byte("efghij")},
	})
	resCap, _, errCap := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"read","handle_token":"`+tok+`","wait_ms":3000,"idle_ms":2000,"max_bytes":7}`), nil)
	if errCap != nil {
		t.Fatalf("read max_bytes cap 失败: %v", errCap)
	}
	if got := decodeToolResultMap(t, resCap)["data"]; got != "abcdefg" || callsCap.Load() != 2 {
		t.Fatalf("max_bytes 上限应立即退出收敛: data=%q calls=%d", got, callsCap.Load())
	}

	callsEOF := setQueuedFakePTYReads(rig.pty, []wirecodec.PTYReadSnap{
		{Data: []byte("bye ")},
		{Data: []byte("world"), EOF: true},
	})
	resEOF, _, errEOF := rig.reg.CallTool(ctx, protocol.ToolNameTerminalSession, jsontext.Value(`{"action":"read","handle_token":"`+tok+`","wait_ms":3000,"idle_ms":2000}`), nil)
	if errEOF != nil {
		t.Fatalf("read EOF 收敛失败: %v", errEOF)
	}
	mEOF := decodeToolResultMap(t, resEOF)
	if mEOF["data"] != "bye world" || mEOF["eof"] != true || callsEOF.Load() != 2 {
		t.Fatalf("EOF 应立即退出收敛: map=%+v calls=%d", mEOF, callsEOF.Load())
	}
}

func assertErrWording(t *testing.T, err, wantSentinel error, wantSubstr, forbidSubstr string) {
	t.Helper()
	if !errors.Is(err, wantSentinel) || !strings.Contains(err.Error(), wantSubstr) || strings.Contains(err.Error(), forbidSubstr) {
		t.Fatalf("错误文案失配: wantSentinel=%v want=%q forbid=%q got=%v", wantSentinel, wantSubstr, forbidSubstr, err)
	}
}

func TestRegistry_RequestIDWordingSeparation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newCallToolRig(t)

	openReq := jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"vnc","display_num":1,"request_id":"req-w3-gui"}`)
	res, _, err := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openReq, nil)
	if err != nil {
		t.Fatalf("gui open_session 失败: %v", err)
	}
	tok := decodeToolResultMap(t, res)["handle_token"].(string)

	_, _, guiDriftErr := rig.reg.CallTool(ctx, protocol.ToolNameGUI, jsontext.Value(`{"action":"open_session","target":"n1","session_kind":"vnc","display_num":2,"request_id":"req-w3-gui"}`), nil)
	assertErrWording(t, guiDriftErr, protocol.ErrInvalidParams, "GUI session", "tunnel")
	if _, _, err := rig.reg.CallTool(ctx, protocol.ToolNameGUI, jsontext.Value(`{"action":"close_session","handle_token":"`+tok+`"}`), nil); err != nil {
		t.Fatalf("gui close_session 失败: %v", err)
	}
	_, _, guiClosedErr := rig.reg.CallTool(ctx, protocol.ToolNameGUI, openReq, nil)
	assertErrWording(t, guiClosedErr, ErrHandleNotFound, "GUI session", "tunnel")

	_, hit, lease, err := rig.reg.tunnelIdem.Acquire(ctx, &rig.reg.mu, "req-w3-tun", "dig-1", ErrHandleNotFound)
	if err != nil || hit || lease == nil {
		t.Fatalf("tunnelIdem.Acquire 失败: hit=%v err=%v", hit, err)
	}
	cached, _ := protocol.NewToolSuccessResult(map[string]any{"handle_token": "tun-1"})
	rig.reg.mu.Lock()
	lease.CommitLocked("tun-1", cached)
	rig.reg.mu.Unlock()

	_, _, _, tunDriftErr := rig.reg.tunnelIdem.Acquire(ctx, &rig.reg.mu, "req-w3-tun", "dig-2", ErrHandleNotFound)
	assertErrWording(t, tunDriftErr, protocol.ErrInvalidParams, "tunnel", "GUI session")
	rig.reg.mu.Lock()
	rig.reg.tunnelIdem.MarkClosedLocked("req-w3-tun", "tun-1")
	rig.reg.mu.Unlock()
	_, _, _, tunClosedErr := rig.reg.tunnelIdem.Acquire(ctx, &rig.reg.mu, "req-w3-tun", "dig-1", ErrHandleNotFound)
	assertErrWording(t, tunClosedErr, ErrHandleNotFound, "tunnel", "GUI session")
}
