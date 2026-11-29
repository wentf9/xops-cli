package tck_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// 本文件通过纯内存与临时管道参考桩自测 ADR-019 新增 TCK 套件与可选扩展契约。

type memCanonicalResolver struct {
	hosts  map[string][]string
	cnames map[string]string
}

func (r memCanonicalResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return nil, ports.ErrInvalidArgument
	}
	addrs, ok := r.hosts[strings.ToLower(strings.TrimSuffix(host, "."))]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return slices.Clone(addrs), nil
}

func (r memCanonicalResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if ctx == nil {
		return "", ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", ports.ErrInvalidArgument
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if target, ok := r.cnames[key]; ok {
		return target, nil
	}
	if _, ok := r.hosts[key]; ok {
		return key, nil
	}
	return "", ports.ErrNotFound
}

type memDiagnosticSink struct {
	mu      sync.Mutex
	records []ports.DiagnosticRecord
}

func (s *memDiagnosticSink) Emit(ctx context.Context, rec ports.DiagnosticRecord) {
	if ctx == nil || ctx.Err() != nil || !rec.IsValid() {
		return
	}
	s.mu.Lock()
	s.records = append(s.records, rec)
	s.mu.Unlock()
}

func (s *memDiagnosticSink) snapshot() []ports.DiagnosticRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.records)
}

type memHeadlessAskpassInteraction struct {
	secretText string
}

func (memHeadlessAskpassInteraction) CanInteract() bool     { return false }
func (memHeadlessAskpassInteraction) CanPromptSecret() bool { return true }
func (memHeadlessAskpassInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	if ctx == nil {
		return security.VerdictDeny, ports.ErrNilContext
	}
	if !req.IsValid() {
		return security.VerdictDeny, ports.ErrInvalidArgument
	}
	if !req.AllowAskpass() {
		return security.VerdictDeny, ports.ErrInteractionUnavailable
	}
	return security.VerdictAllow, nil
}
func (memHeadlessAskpassInteraction) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	if ctx == nil {
		return zero[ports.ApprovalDecisionResponse](), ports.ErrNilContext
	}
	if !env.IsValid() {
		return zero[ports.ApprovalDecisionResponse](), ports.ErrInvalidArgument
	}
	return zero[ports.ApprovalDecisionResponse](), ports.ErrInteractionUnavailable
}
func (memHeadlessAskpassInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if ctx == nil {
		return "", ports.ErrNilContext
	}
	if !req.IsValid() {
		return "", ports.ErrInvalidArgument
	}
	return "", ports.ErrInteractionUnavailable
}
func (m memHeadlessAskpassInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(*secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !req.IsValid() {
		return ports.ErrInvalidArgument
	}
	if !req.AllowAskpass() {
		return ports.ErrInteractionUnavailable
	}
	return secret.WithBytes([]byte(m.secretText), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

type memSuspendableHandle struct {
	*memTerminalHandle
	onSuspend func()
}

func (h *memSuspendableHandle) Suspend() error {
	if h.onSuspend != nil {
		h.onSuspend()
	}
	return nil
}

type memNativeTTYTerminal struct {
	memTerminalPort
	omitStderr bool
	onSuspend  func()
}

func (p memNativeTTYTerminal) WithRawTerminal(ctx context.Context, fn func(ports.TerminalHandle) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	h := &memSuspendableHandle{
		memTerminalHandle: &memTerminalHandle{size: p.size, resize: make(chan ports.TerminalSize)},
		onSuspend:         p.onSuspend,
	}
	defer close(h.resize)
	return fn(h)
}

func (p memNativeTTYTerminal) WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *ports.NativeTTYFile) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	if p.omitStderr {
		return fn(r, w, nil)
	}
	return fn(r, w, w)
}

// TestTCKOpenSSHCompatSuites 自测 CanonicalResolverPort、DiagnosticSink、headless askpass 与 NativeTTYFDProvider TCK 契约。
func TestTCKOpenSSHCompatSuites(t *testing.T) {
	tck.RunCanonicalResolverSuite(t, tck.CanonicalResolverFixture{
		NewResolver: func(*testing.T) ports.CanonicalResolverPort {
			return memCanonicalResolver{
				hosts:  map[string][]string{"web.prod.internal": {"10.10.0.10"}},
				cnames: map[string]string{"web.alias.internal": "web.prod.internal"},
			}
		},
		KnownHost:     "web.prod.internal",
		CNAMEAlias:    "web.alias.internal",
		ExpectedCNAME: "web.prod.internal",
		UnknownHost:   "nxdomain.invalid",
	})

	tck.RunDiagnosticSinkSuite(t, tck.DiagnosticSinkFixture{
		NewSink: func(*testing.T) (ports.DiagnosticSink, func() []ports.DiagnosticRecord) {
			s := &memDiagnosticSink{}
			return s, s.snapshot
		},
	})

	tck.RunInteractionSuite(t, tck.InteractionFixture{
		NewInteraction: func(*testing.T) ports.InteractionPort {
			return memInteractionPort{secretText: tck.TestSecretTokenA, replyText: "prod-east"}
		},
		NewHeadlessAskpassInteraction: func(*testing.T) ports.InteractionPort {
			return memHeadlessAskpassInteraction{secretText: tck.TestSecretTokenA}
		},
		ExpectedSecret: tck.TestSecretTokenA,
		ExpectedText:   "prod-east",
	})

	ttySize, err := ports.NewTerminalSize(100, 30)
	if err != nil {
		t.Fatal(err)
	}
	var suspendCalls int
	tck.RunTerminalSuite(t, tck.TerminalFixture{
		NewTerminal: func(*testing.T) ports.TerminalPort {
			return memNativeTTYTerminal{
				memTerminalPort: memTerminalPort{size: ttySize},
				onSuspend:       func() { suspendCalls++ },
			}
		},
		ExpectInteractive: true,
	})
	if suspendCalls != 0 {
		t.Fatalf("默认 ExerciseSuspend=false 不得调用 Suspend()，实际调用 %d 次", suspendCalls)
	}
	// 验证显式启用 ExerciseSuspend 且允许 2 句柄终端（stderr == nil）通过 TCK。
	tck.RunTerminalSuite(t, tck.TerminalFixture{
		NewTerminal: func(*testing.T) ports.TerminalPort {
			return memNativeTTYTerminal{
				memTerminalPort: memTerminalPort{size: ttySize},
				omitStderr:      true,
				onSuspend:       func() { suspendCalls++ },
			}
		},
		ExpectInteractive: true,
		ExerciseSuspend:   true,
	})
	if suspendCalls == 0 {
		t.Fatal("ExerciseSuspend=true 时必须调用 SuspendableTerminalHandle.Suspend()")
	}
}
