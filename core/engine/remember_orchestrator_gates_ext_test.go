package engine_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

type scriptedInteractionPort struct {
	mu          sync.Mutex
	interactive bool
	textQueue   []string
	secretQueue [][]byte
	textReqs    []ports.TextPromptRequest
	secretReqs  []ports.SecretPromptRequest
}

var (
	_ ports.InteractionPort     = (*scriptedInteractionPort)(nil)
	_ ports.SecretPromptCapable = (*scriptedInteractionPort)(nil)
)

func newScriptedInteractionPort(interactive bool) *scriptedInteractionPort {
	return &scriptedInteractionPort{interactive: interactive}
}

func (p *scriptedInteractionPort) pushText(replies ...string) {
	p.mu.Lock()
	p.textQueue = append(p.textQueue, replies...)
	p.mu.Unlock()
}

func (p *scriptedInteractionPort) pushSecret(replies ...string) {
	p.mu.Lock()
	for _, r := range replies {
		p.secretQueue = append(p.secretQueue, []byte(r))
	}
	p.mu.Unlock()
}

func (p *scriptedInteractionPort) resetRecordings() {
	p.mu.Lock()
	p.textReqs = nil
	p.secretReqs = nil
	p.mu.Unlock()
}

func (p *scriptedInteractionPort) recordedCounts() (texts, secrets int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.textReqs), len(p.secretReqs)
}

func (p *scriptedInteractionPort) recordedSecretReqs() []ports.SecretPromptRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.secretReqs)
}

func (p *scriptedInteractionPort) recordedTextReqs() []ports.TextPromptRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.textReqs)
}

func (p *scriptedInteractionPort) CanInteract() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.interactive
}

func (p *scriptedInteractionPort) CanPromptSecret() bool { return p.CanInteract() }

func (p *scriptedInteractionPort) Confirm(_ context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	if !req.IsValid() {
		return security.VerdictDeny, ports.ErrInvalidArgument
	}
	if !p.CanInteract() {
		return security.VerdictDeny, ports.ErrInteractionUnavailable
	}
	return security.VerdictAllow, nil
}

func (p *scriptedInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !req.IsValid() {
		return "", ports.ErrInvalidArgument
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.interactive {
		return "", ports.ErrInteractionUnavailable
	}
	p.textReqs = append(p.textReqs, req)
	if len(p.textQueue) == 0 {
		return "", ports.ErrInteractionCanceled
	}
	ans := p.textQueue[0]
	p.textQueue = p.textQueue[1:]
	if ans == "" && !req.AllowEmpty() {
		return "", ports.ErrInteractionCanceled
	}
	return ans, nil
}

//xops:syncclosure
//xops:borrowed
func (p *scriptedInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !req.IsValid() || fn == nil {
		return ports.ErrInvalidArgument
	}
	p.mu.Lock()
	if !p.interactive {
		p.mu.Unlock()
		return ports.ErrInteractionUnavailable
	}
	p.secretReqs = append(p.secretReqs, req)
	if len(p.secretQueue) == 0 {
		p.mu.Unlock()
		return ports.ErrInteractionCanceled
	}
	raw := bytes.Clone(p.secretQueue[0])
	p.secretQueue = p.secretQueue[1:]
	p.mu.Unlock()
	if len(raw) == 0 && !req.AllowEmpty() {
		return ports.ErrInteractionCanceled
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func TestEngine_AutoRemember_LockedVaultInteractiveUnlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "locked-ssh-pw", "unused")
	rig := newRememberRig(t, srv, rememberRigOpt{
		rememberMode:     engine.RememberAlways,
		initAndLockVault: "vault-master-pass",
	})
	defer rig.close(t)

	rig.ui.pushSecret("locked-ssh-pw", "vault-master-pass")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22921", CLIOptions: acceptNewCLIOpts(),
		Command: "id", RememberAlias: "unlocked-node",
	})
	assertExecOK(t, out, err, "锁定库按需解锁自动记忆")

	secretReqs := rig.ui.recordedSecretReqs()
	if len(secretReqs) != 2 {
		t.Fatalf("期望 2 次 SecretPrompt（SSH 登录 + Vault 解锁），实际=%d", len(secretReqs))
	}
	unlockReq := secretReqs[1]
	unlockMsg, hasUnlockMsg := unlockReq.BodyMessage().Get()
	if unlockReq.AllowAskpass() || !hasUnlockMsg || unlockMsg.ID() != domi18n.KeyUCCredVaultUnlockPrompt {
		t.Fatalf("离线库解锁提示必须禁用 askpass 且使用 KeyUCCredVaultUnlockPrompt: allowAskpass=%v ok=%v key=%v",
			unlockReq.AllowAskpass(), hasUnlockMsg, unlockMsg.ID())
	}
	assertSavedNodePasswordAndZeroPromptReExec(t, ctx, rig, "unlocked-node", "locked-ssh-pw")
}

func TestEngine_AutoRemember_FailClosedGates(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	assertFailClosedGateCase(t, ctx, "StrictAgent", rememberRigOpt{
		profile: engine.PolicyProfileStrictAgent, rememberMode: engine.RememberAlways,
	}, false, false)
	assertFailClosedGateCase(t, ctx, "AttachedMCP", rememberRigOpt{
		rememberMode: engine.RememberAlways,
	}, true, false)
	assertFailClosedGateCase(t, ctx, "BatchMode", rememberRigOpt{
		rememberMode: engine.RememberAlways,
	}, false, true)
	assertFailClosedGateCase(t, ctx, "NilInteraction", rememberRigOpt{
		rememberMode: engine.RememberAlways, nilInteraction: true,
	}, false, false)
	assertFailClosedGateCase(t, ctx, "NonInteractiveTTY", rememberRigOpt{
		rememberMode: engine.RememberAlways, nonInteractiveUI: true,
	}, false, false)
}

func mustAttachTestMCPServer(t *testing.T, ctx context.Context, rig *rememberRig) func() {
	t.Helper()
	transferRoot, _ := pathalg.ParseLocalDir("/mcp-gate/transfers")
	artifactRoot, _ := pathalg.ParseLocalDir("/mcp-gate/artifacts")
	_ = rig.base.rootFS.EnsureRoot(transferRoot, 0o700)
	_ = rig.base.rootFS.EnsureRoot(artifactRoot, 0o700)
	mcpSrv, err := rig.eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(transferRoot), ArtifactRoot: algebraic.Some(artifactRoot),
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	return func() { _ = mcpSrv.Close(ctx) }
}

func assertNoRememberPromptsOrMutations(t *testing.T, ctx context.Context, name string, rig *rememberRig) {
	t.Helper()
	nodes, _, err := rig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil || len(nodes) != 0 || len(rig.noticeKeys()) != 0 {
		t.Fatalf("%s 应强制 RememberNever（零保存零通知）: nodes=%d notices=%v err=%v", name, len(nodes), rig.noticeKeys(), err)
	}
	if rig.ui == nil {
		return
	}
	if texts, secrets := rig.ui.recordedCounts(); texts != 0 || secrets != 0 {
		t.Fatalf("%s 不应触发任何交互提示: texts=%d secrets=%d", name, texts, secrets)
	}
}

func assertFailClosedGateCase(t *testing.T, ctx context.Context, name string, opt rememberRigOpt, attachMCP, batchMode bool) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		srv := newRememberSSHStub(t, "unused", "unused")
		rig := newRememberRig(t, srv, opt)
		defer rig.close(t)

		pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_gate")
		srv.authorizedPubs = append(srv.authorizedPubs, pub)
		if attachMCP {
			defer mustAttachTestMCPServer(t, ctx, rig)()
		}
		cliOpts := keyCLIOpts(t, keyPath)
		if batchMode {
			cliOpts = cliOpts.WithBatchMode(true)
		}
		out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "deploy@127.0.0.1:22931", CLIOptions: cliOpts,
			Command: "id", RememberMode: algebraic.Some(engine.RememberAlways), RememberAlias: "blocked-node",
		})
		assertExecOK(t, out, err, name)
		assertNoRememberPromptsOrMutations(t, ctx, name, rig)
	})
}

func TestEngine_AutoRemember_NonFatalDegradationAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	assertNonFatalUnlockFailureAndAliasCollision(t, ctx)
	assertRememberValidationErrors(t, ctx)
}

func assertNonFatalUnlockFailureAndAliasCollision(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "degrade-ssh-pw", "unused")
	rig := newRememberRig(t, srv, rememberRigOpt{
		rememberMode:     engine.RememberAlways,
		initAndLockVault: "real-master-pw",
	})
	defer rig.close(t)

	sub, err := rig.eng.SystemBus().SubscribeWithBuffer(16)
	if err != nil {
		t.Fatalf("SystemBus.SubscribeWithBuffer: %v", err)
	}
	defer sub.Close()

	rig.ui.pushSecret("degrade-ssh-pw", "wrong-master-pw")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22941", CLIOptions: acceptNewCLIOpts(), Command: "echo ok",
	})
	assertExecOK(t, out, err, "解锁失败非致命降级")
	if !slices.Contains(rig.noticeKeys(), domi18n.KeyUCEngineRememberWarnFailed) {
		t.Fatalf("期望 OnRememberNotice 收到 KeyUCEngineRememberWarnFailed，实际=%v", rig.noticeKeys())
	}
	assertSystemBusHasDiagnosticCode(t, ctx, sub, "auto_remember_failed")
	if len(rig.diagSink.Records()) == 0 {
		t.Fatalf("期望 DiagnosticSink 记录降级诊断")
	}

	pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_dup")
	srv.authorizedPubs = append(srv.authorizedPubs, pub)
	kp, _ := inventory.ParseKeyPathSpec(keyPath)
	pkAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "taken-alias", "127.0.0.1:22942", "deploy", pkAuth)

	rig.resetNotices()
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22943", CLIOptions: keyCLIOpts(t, keyPath),
		Command: "echo ok2", RememberAlias: "taken-alias",
	})
	assertExecOK(t, out, err, "别名冲突非致命降级")
	if !slices.Contains(rig.noticeKeys(), domi18n.KeyUCEngineRememberWarnFailed) {
		t.Fatalf("别名冲突期望收到 KeyUCEngineRememberWarnFailed，实际=%v", rig.noticeKeys())
	}
}

func assertSystemBusHasDiagnosticCode(t *testing.T, ctx context.Context, sub *events.SystemSubscription, wantCode string) {
	t.Helper()
	count := sub.Delivered()
	for range count {
		ev, ok, err := sub.Next(ctx)
		if err != nil || !ok {
			break
		}
		if diag, ok := ev.(*events.DiagnosticEvent); ok && diag.Code() == wantCode {
			return
		}
	}
	t.Fatalf("SystemBus 未观测到 DiagnosticEvent(code=%s)", wantCode)
}

func assertRememberValidationErrors(t *testing.T, ctx context.Context) {
	t.Helper()
	if m, err := engine.ParseRememberPromptedMode("ask"); err != nil || m != engine.RememberAsk {
		t.Fatalf("ParseRememberPromptedMode(ask) 失配: m=%v err=%v", m, err)
	}
	if _, err := engine.ParseRememberPromptedMode("bogus"); err == nil {
		t.Fatalf("ParseRememberPromptedMode(bogus) 期望返回错误")
	}

	srv := newRememberSSHStub(t, "unused", "unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAsk})
	defer rig.close(t)
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22949", CLIOptions: acceptNewCLIOpts(), Command: "id",
		RememberMode: algebraic.Some(engine.RememberInvalid),
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非法 RememberMode 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22949", CLIOptions: acceptNewCLIOpts(), Command: "id",
		RememberAlias: "bad alias/with spaces",
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非法 RememberAlias 期望 ErrInvalidRequest，实际=%v", err)
	}
}
