package gate

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func baseTestTime() time.Time {
	return time.Date(2026, time.May, 15, 10, 0, 0, 0, time.UTC)
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Since(t time.Time) time.Duration {
	return c.Now().Sub(t)
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	kept := c.timers[:0]
	for _, tm := range c.timers {
		if tm.stopped {
			continue
		}
		if !now.Before(tm.deadline) {
			tm.stopped = true
			select {
			case tm.ch <- now:
			default:
			}
			continue
		}
		kept = append(kept, tm)
	}
	c.timers = kept
	c.mu.Unlock()
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

func (c *fakeClock) NewTimer(d time.Duration) ports.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	tm := &fakeTimer{clk: c, ch: make(chan time.Time, 1), deadline: c.now.Add(d)}
	if d <= 0 {
		tm.stopped = true
		tm.ch <- c.now
		return tm
	}
	c.timers = append(c.timers, tm)
	return tm
}

func (c *fakeClock) Sleep(ctx context.Context, _ time.Duration) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	return ctx.Err()
}

type fakeTimer struct {
	clk      *fakeClock
	ch       chan time.Time
	deadline time.Time
	stopped  bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }
func (t *fakeTimer) Stop() bool {
	if t == nil || t.clk == nil {
		return false
	}
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	wasActive := !t.stopped
	t.stopped = true
	return wasActive
}
func (t *fakeTimer) Reset(d time.Duration) bool {
	if t == nil || t.clk == nil {
		return false
	}
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	wasActive := !t.stopped
	t.deadline = t.clk.now.Add(d)
	t.stopped = false
	if d <= 0 {
		t.stopped = true
		select {
		case t.ch <- t.clk.now:
		default:
		}
		return wasActive
	}
	t.clk.timers = append(t.clk.timers, t)
	return wasActive
}

type fakeEntropy struct {
	mu   sync.Mutex
	next byte
	err  error
}

func newFakeEntropy(seed byte) *fakeEntropy {
	if seed == 0 {
		seed = 1
	}
	return &fakeEntropy{next: seed}
}

func (e *fakeEntropy) Read(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err != nil {
		return 0, e.err
	}
	for i := range p {
		e.next++
		if e.next == 0 {
			e.next = 1
		}
		p[i] = e.next
	}
	return len(p), nil
}

type fakeAuditSink struct {
	procID ports.ProcessInstanceID

	mu                        sync.Mutex
	closed                    bool
	stageErr                  error
	unstageErr                error
	authWriteErr              error
	finalWriteErr             error
	deniedWriteErr            error
	failFinalizedAtCall1Based int
	finalCalls                int
	onRecord                  func(entry ports.AuditEntry)

	trace   []string
	staged  map[security.OperationID]bool
	lockLog []string
	entries []ports.AuditEntry
}

func newFakeAuditSink(t *testing.T, procName string) *fakeAuditSink {
	t.Helper()
	pid, err := ports.ParseProcessInstanceID(procName)
	if err != nil {
		t.Fatalf("ParseProcessInstanceID(%q): %v", procName, err)
	}
	return &fakeAuditSink{
		procID: pid,
		staged: make(map[security.OperationID]bool),
	}
}

func (s *fakeAuditSink) ProcessInstanceID() ports.ProcessInstanceID {
	if s == nil {
		return algebraic.Zero[ports.ProcessInstanceID]()
	}
	return s.procID
}

func (s *fakeAuditSink) StageOperation(ctx context.Context, opID security.OperationID) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !opID.IsValid() {
		return ports.ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ports.ErrClosed
	}
	s.trace = append(s.trace, "stage:"+opID.String())
	if s.stageErr != nil {
		return s.stageErr
	}
	s.staged[opID] = true
	s.lockLog = append(s.lockLog, "+"+opID.String())
	return nil
}

func (s *fakeAuditSink) UnstageOperation(ctx context.Context, opID security.OperationID) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !opID.IsValid() {
		return ports.ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ports.ErrClosed
	}
	s.trace = append(s.trace, "unstage:"+opID.String())
	if s.unstageErr != nil {
		return s.unstageErr
	}
	delete(s.staged, opID)
	s.lockLog = append(s.lockLog, "-"+opID.String())
	return nil
}

func (s *fakeAuditSink) Record(ctx context.Context, entry ports.AuditEntry) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !entry.IsValid() {
		return ports.ErrInvalidAuditEntry
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ports.ErrClosed
	}
	s.trace = append(s.trace, "record:"+entry.Phase().String()+":"+entry.OperationID().String())
	err := s.injectedRecordErrLocked(entry)
	hook := s.onRecord
	if err == nil {
		s.entries = append(s.entries, entry)
	}
	s.mu.Unlock()

	if hook != nil {
		hook(entry)
	}
	return err
}

func (s *fakeAuditSink) injectedRecordErrLocked(entry ports.AuditEntry) error {
	switch entry.Phase() {
	case ports.AuditPhaseAuthorized:
		return s.authWriteErr
	case ports.AuditPhaseDenied:
		return s.deniedWriteErr
	case ports.AuditPhaseFinalized:
		s.finalCalls++
		if s.finalWriteErr != nil && (s.failFinalizedAtCall1Based == 0 || s.finalCalls == s.failFinalizedAtCall1Based) {
			return s.finalWriteErr
		}
	}
	return nil
}

func (s *fakeAuditSink) Close() error {
	s.mu.Lock()
	s.closed = true
	clear(s.staged)
	s.mu.Unlock()
	return nil
}

func (s *fakeAuditSink) recordEvent(tag string) {
	s.mu.Lock()
	s.trace = append(s.trace, tag)
	s.mu.Unlock()
}

func (s *fakeAuditSink) snapshotTrace() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.trace)
}

func (s *fakeAuditSink) snapshotEntries() []ports.AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.entries)
}

func (s *fakeAuditSink) stagedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.staged)
}

func (s *fakeAuditSink) orphanOpIDs() []security.OperationID {
	s.mu.Lock()
	defer s.mu.Unlock()
	authOps := make(map[security.OperationID]bool)
	for _, e := range s.entries {
		switch e.Phase() {
		case ports.AuditPhaseAuthorized:
			authOps[e.OperationID()] = true
		case ports.AuditPhaseFinalized:
			delete(authOps, e.OperationID())
		}
	}
	out := make([]security.OperationID, 0, len(authOps))
	for opID := range authOps {
		out = append(out, opID)
	}
	return out
}

type fakeReconciler struct {
	mu             sync.Mutex
	scannedLocks   int
	liveLocks      int
	deadLocks      int
	crashedOps     []security.OperationID
	auditScanCount int
	err            error
	returnInvalid  bool
}

func (r *fakeReconciler) ReconcileCrashedAudits(ctx context.Context, now time.Time) (ports.CrashReconcileReport, error) {
	zRep := algebraic.Zero[ports.CrashReconcileReport]()
	if ctx == nil {
		return zRep, ports.ErrNilContext
	}
	if !isValidRFC3339Time(now) {
		return zRep, ports.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return zRep, r.err
	}
	if r.returnInvalid {
		return zRep, nil
	}
	if r.deadLocks == 0 && len(r.crashedOps) == 0 {
		return ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
			ScannedLocks:     r.scannedLocks,
			LiveLocksSkipped: r.liveLocks,
		})
	}
	r.auditScanCount++
	rep, err := ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
		ScannedLocks:      r.scannedLocks,
		LiveLocksSkipped:  r.liveLocks,
		DeadLocksClaimed:  r.deadLocks,
		AbortedOperations: r.crashedOps,
	})
	if err != nil {
		return zRep, err
	}
	r.deadLocks = 0
	r.crashedOps = nil
	return rep, nil
}

type fakeApprover struct {
	canApprove bool
	channel    ports.ApprovalChannel
	promptFn   func(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error)
}

func (f *fakeApprover) CanApprove() bool { return f != nil && f.canApprove }
func (f *fakeApprover) Channel() ports.ApprovalChannel {
	if f == nil || !f.channel.IsValid() {
		return ports.ApprovalChannelTTY
	}
	return f.channel
}
func (f *fakeApprover) PromptApproval(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
	if f == nil || !f.canApprove || f.promptFn == nil {
		return algebraic.Zero[ports.ApprovalDecisionResponse](), ports.ErrApprovalChannelUnavailable
	}
	return f.promptFn(ctx, req)
}

func mustEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint(%q,%d): %v", host, port, err)
	}
	return ep
}

func mustBinding(t *testing.T, capKind security.CapabilityKind, tool, action, nodeID string, paths ...string) security.OperationBinding {
	t.Helper()
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     capKind,
		Tool:           tool,
		Action:         action,
		NodeID:         nodeID,
		Endpoint:       algebraic.Some(mustEndpoint(t, "198.51.100.20", 22)),
		CanonicalPaths: paths,
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	return b
}

func mustPolicy(t *testing.T, threshold security.RiskLevel, patterns ...string) GuardrailPolicy {
	t.Helper()
	pol, err := NewGuardrailPolicyFromPatterns(threshold, patterns)
	if err != nil {
		t.Fatalf("NewGuardrailPolicyFromPatterns: %v", err)
	}
	return pol
}

func mustClassifiedPolicy(t *testing.T, threshold security.RiskLevel, rules ...pathalg.ProtectedRule) GuardrailPolicy {
	t.Helper()
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: threshold,
		ProtectedRules:    rules,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

func mustGate(t *testing.T, cfg GateConfig) *Gate {
	t.Helper()
	g, err := NewGate(cfg)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	return g
}

func mustSystemBus(t *testing.T) *events.SystemBus {
	t.Helper()
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	if err != nil {
		t.Fatalf("NewSystemBus: %v", err)
	}
	return bus
}

func peekSingleActiveHandleFlag(t *testing.T, g *Gate) *atomic.Bool {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.activeHandles) != 1 {
		t.Fatalf("期望活跃句柄数=1，实际=%d", len(g.activeHandles))
	}
	for _, flag := range g.activeHandles {
		return flag
	}
	t.Fatal("未找到活跃句柄")
	return nil
}

func verifyNoGoroutineLeak(t *testing.T) {
	t.Helper()
	goleak.VerifyNone(t)
}

func requireNoErr(t *testing.T, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s 返回非预期错误: %v", label, err)
	}
}

func requireErrIs(t *testing.T, err, target error, label string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s 期望匹配 %v，实际=%v", label, target, err)
	}
}

func requireTrue(t *testing.T, cond bool, msg string) {
	t.Helper()
	if !cond {
		t.Fatal(msg)
	}
}

func mustNewRequest[C security.Capability](t *testing.T, spec GateRequestSpec[C]) GateRequest[C] {
	t.Helper()
	req, err := NewGateRequest(spec)
	requireNoErr(t, err, "NewGateRequest")
	return req
}

var errSimulatedENOSPC = errors.New("write audit.jsonl: no space left on device (ENOSPC)")
