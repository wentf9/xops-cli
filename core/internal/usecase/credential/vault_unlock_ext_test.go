package credential_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

// blockingInteractionPort 阻塞等待 PromptSecret 的上下文取消，用于配合 SimClock.Advance 确定性测试 PromptTimeout。
type blockingInteractionPort struct {
	base    *sim.SimInteractionPort
	entered chan struct{}
}

func (b *blockingInteractionPort) CanInteract() bool { return true }
func (b *blockingInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return b.base.Confirm(ctx, req)
}
func (b *blockingInteractionPort) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	return b.base.PromptApproval(ctx, env)
}
func (b *blockingInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return b.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (b *blockingInteractionPort) PromptSecret(ctx context.Context, _ ports.SecretPromptRequest, _ func(box *secret.SecretBox) error) error {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// slowKDFVaultControl 在 Init/Unlock 回调内主动推进时钟超过 PromptTimeout，验证超时仅约束输入阶段而不截断慢 KDF。
type slowKDFVaultControl struct {
	base  *sim.SimVault
	clock *sim.SimClock
	step  time.Duration
}

func (s *slowKDFVaultControl) Status(ctx context.Context) (ports.VaultStatus, error) {
	return s.base.Status(ctx)
}
func (s *slowKDFVaultControl) Lock(ctx context.Context) error { return s.base.Lock(ctx) }
func (s *slowKDFVaultControl) Init(ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	s.clock.Advance(s.step)
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.base.Init(ctx, pass)
}
func (s *slowKDFVaultControl) Unlock(ctx context.Context,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	s.clock.Advance(s.step)
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.base.Unlock(ctx, pass)
}

func TestVaultControl_KeyFileHeadlessAndNonInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newCredHarness(t, inventory.EmptyGraph(), true)
	h.vault.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	h.vault.SetNonInteractive(true)

	// 构造无 Interaction 端口的纯无头服务：key_file 模式即使 NonInteractive=true 且 Interaction==nil 也必须全链路放行。
	headlessSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: nil, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(headless): %v", err)
	}
	prompt := mustPrompt(t, "Passphrase")
	if err := headlessSvc.InitInteractive(ctx, credential.InteractiveVaultControlRequest{Prompt: prompt}); err != nil {
		t.Fatalf("key_file 无头 InitInteractive 失败: %v", err)
	}
	if err := headlessSvc.Lock(ctx, credential.VaultControlRequest{}); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := headlessSvc.UnlockInteractive(ctx, credential.InteractiveVaultControlRequest{Prompt: prompt}); err != nil {
		t.Fatalf("key_file 无头 UnlockInteractive 失败: %v", err)
	}

	// 显式 InitWithKeyFile / UnlockWithKeyFile 验证。
	kfVault := sim.NewUninitializedSimVault(h.rng.Fork())
	kfVault.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	ppVault := sim.NewUninitializedSimVault(h.rng.Fork())
	ppVault.SetUnlockMode(ports.VaultUnlockModePassphrase)
	router, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{
		"kf": kfVault,
		"pp": ppVault,
	})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: kfVault, VaultControlRouter: router, Store: h.store,
		Interaction: nil, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.InitWithKeyFile(ctx, credential.VaultControlRequest{Store: "pp"}); !errors.Is(err, credential.ErrInvalidRequest) {
		t.Fatalf("passphrase 库调 InitWithKeyFile 期望 ErrInvalidRequest，实际=%v", err)
	}
	if err := svc.InitWithKeyFile(ctx, credential.VaultControlRequest{Store: "kf"}); err != nil {
		t.Fatalf("InitWithKeyFile(kf): %v", err)
	}
	if err := svc.Lock(ctx, credential.VaultControlRequest{Store: "kf"}); err != nil {
		t.Fatalf("Lock(kf): %v", err)
	}
	if err := svc.UnlockWithKeyFile(ctx, credential.VaultControlRequest{Store: "kf"}); err != nil {
		t.Fatalf("UnlockWithKeyFile(kf): %v", err)
	}
	if st, err := svc.Status(ctx, credential.StatusRequest{Store: "kf"}); err != nil || !st.IsUnlocked() {
		t.Fatalf("UnlockWithKeyFile 后期望 Unlocked: st=%+v err=%v", st, err)
	}
}

func TestVaultControl_NonInteractiveBlocksPassphraseAndSaga(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newCredHarness(t, inventory.EmptyGraph(), true)
	h.vault.SetUnlockMode(ports.VaultUnlockModePassphrase)
	h.vault.SetNonInteractive(true)
	cui := &countingInteractionPort{base: h.ui}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: cui, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	p := mustPrompt(t, "Master")
	if err := svc.InitInteractive(ctx, credential.InteractiveVaultControlRequest{Prompt: p}); !errors.Is(err, credential.ErrInteractionUnavailable) || cui.promptHits.Load() != 0 {
		t.Fatalf("NonInteractive=true 应阻断 passphrase InitInteractive 且零弹窗: err=%v hits=%d", err, cui.promptHits.Load())
	}

	// 非交互初始化并解锁后，再验证 ExecuteVaultSagaInteractive 同样受 NonInteractive=true 拦截。
	if err := svc.InitFromBytes(ctx, credential.VaultControlRequest{}, []byte("master-pw")); err != nil {
		t.Fatalf("InitFromBytes: %v", err)
	}
	ref := mustRef(t, "sim-aes256gcm", "ni-item")
	_, err = svc.ExecuteVaultSagaInteractive(ctx, credential.InteractiveVaultSagaRequest{
		Prompt: p,
		Saga: credential.VaultSagaRequest{
			NewRef: ref,
			MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
				return snap.Graph(), nil
			},
		},
	})
	if !errors.Is(err, credential.ErrInteractionUnavailable) || cui.promptHits.Load() != 0 {
		t.Fatalf("NonInteractive=true 应阻断 ExecuteVaultSagaInteractive 且零弹窗: err=%v hits=%d", err, cui.promptHits.Load())
	}
}

func TestVaultControl_PromptTimeoutDeterministicAndDoesNotTruncateSlowKDF(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newCredHarness(t, inventory.EmptyGraph(), true)
	h.vault.SetPromptTimeout(algebraic.Some(algebraic.FromStdDuration(5 * time.Second)))

	// 1. 人类输入阻塞超过 PromptTimeout -> SimClock.Advance 确定性返回 context.DeadlineExceeded。
	blocker := &blockingInteractionPort{base: h.ui, entered: make(chan struct{}, 1)}
	svcTimeout, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: blocker, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(timeout): %v", err)
	}
	doneCh := make(chan error, 1)
	if err := conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			doneCh <- svcTimeout.InitInteractive(gCtx, credential.InteractiveVaultControlRequest{Prompt: mustPrompt(t, "Master")})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-blocker.entered
		h.clock.Advance(6 * time.Second)
		return nil
	}); err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if err := <-doneCh; !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("PromptTimeout 到期期望纯 context.DeadlineExceeded，实际=%v", err)
	}

	// 2. 慢 KDF 耗时远超 PromptTimeout（10s > 5s）：回调内推进时钟绝不得截断外层 authCtx！
	slowCtrl := &slowKDFVaultControl{base: h.vault, clock: h.clock, step: 10 * time.Second}
	h.ui.SetReplies("", []byte("kdf-pass-123"))
	svcSlow, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: slowCtrl, Store: h.store,
		Interaction: h.ui, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(slowKDF): %v", err)
	}
	if err := svcSlow.InitInteractive(ctx, credential.InteractiveVaultControlRequest{Prompt: mustPrompt(t, "Master")}); err != nil {
		t.Fatalf("慢 KDF InitInteractive 不应被 PromptTimeout 截断: %v", err)
	}
	if err := svcSlow.Lock(ctx, credential.VaultControlRequest{}); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := svcSlow.UnlockInteractive(ctx, credential.InteractiveVaultControlRequest{Prompt: mustPrompt(t, "Master")}); err != nil {
		t.Fatalf("慢 KDF UnlockInteractive 不应被 PromptTimeout 截断: %v", err)
	}

	// 3. ExecuteVaultSagaInteractive 同样受目标库 PromptTimeout 约束。
	sagaDone := make(chan error, 1)
	ref := mustRef(t, "sim-aes256gcm", "timeout-saga")
	if err := conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			_, sErr := svcTimeout.ExecuteVaultSagaInteractive(gCtx, credential.InteractiveVaultSagaRequest{
				Prompt: mustPrompt(t, "Secret"),
				Saga: credential.VaultSagaRequest{
					NewRef: ref,
					MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
						return snap.Graph(), nil
					},
				},
			})
			sagaDone <- sErr
			return nil
		}); gErr != nil {
			return gErr
		}
		<-blocker.entered
		h.clock.Advance(6 * time.Second)
		return nil
	}); err != nil {
		t.Fatalf("conc.RunWait(saga): %v", err)
	}
	if err := <-sagaDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ExecuteVaultSagaInteractive PromptTimeout 到期期望 DeadlineExceeded，实际=%v", err)
	}
}

func TestVaultControl_RequireExplicitVaultStoreBlocksImplicitRouting(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newCredHarness(t, inventory.EmptyGraph(), false)
	singleRouter, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"offline": h.vault})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: nil, VaultControlRouter: singleRouter,
		RequireExplicitVaultStore: true, Store: h.store, Interaction: h.ui, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.Status(ctx, credential.StatusRequest{}); !errors.Is(err, credential.ErrInvalidRequest) {
		t.Fatalf("RequireExplicitVaultStore=true 且 Store 为空期望 ErrInvalidRequest，实际=%v", err)
	}
	if st, err := svc.Status(ctx, credential.StatusRequest{Store: "offline"}); err != nil || !st.IsUnlocked() {
		t.Fatalf("显式指定 Store=offline 应成功路由: st=%+v err=%v", st, err)
	}
}
