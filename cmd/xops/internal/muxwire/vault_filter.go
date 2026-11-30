package muxwire

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// InteractiveVaultEngine 抽象脱离后台握手期按目标交互解锁受管凭据库所需的最小引擎契约（*engine.Engine 原生实现）。
type InteractiveVaultEngine interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	ControlledStores() []string
	VaultStatus(ctx context.Context, req engine.VaultOpRequest) (engine.VaultStatus, error)
	VaultUnlockInteractive(ctx context.Context, req engine.InteractiveVaultOpRequest) error
}

var _ InteractiveVaultEngine = (*engine.Engine)(nil)

// CollectReferencedVaultStores 从已解析的目标执行计划中收集所有显式或隐式引用的凭据存储标识集合（去重有序）。
func CollectReferencedVaultStores(resolved engine.ResolvedTarget) []string {
	if !resolved.IsValid() {
		return nil
	}
	plan := resolved.Plan()
	if !plan.IsValid() {
		return nil
	}
	stores := make(map[string]struct{})
	for _, hop := range plan.Hops().Slice() {
		collectAuthSecretStores(hop.Auth(), stores)
	}
	if ref, ok := resolved.PrivilegePasswordRef().Get(); ok && ref.IsValid() {
		stores[ref.Store()] = struct{}{}
	}
	if len(stores) == 0 {
		return nil
	}
	result := make([]string, 0, len(stores))
	for s := range stores {
		result = append(result, s)
	}
	slices.Sort(result)
	return result
}

func collectAuthSecretStores(auth inventory.AuthMethod, stores map[string]struct{}) bool {
	if auth == nil || !auth.IsValid() {
		return false
	}
	switch a := auth.(type) {
	case *inventory.AuthPassword:
		collectPasswordSecretStores(a, stores)
		return true
	case *inventory.AuthPrivateKey:
		collectPrivateKeySecretStores(a, stores)
		return true
	case *inventory.AuthAgent:
		// Agent 认证不依赖离线凭据存储
		return true
	case *inventory.AuthKeyboardInteractive:
		return collectKbdSecretStores(a, stores)
	case *inventory.AuthComposite:
		return collectCompositeSecretStores(a, stores)
	default:
		// fail-closed: 未知变体拒绝放行
		return false
	}
}

func collectPasswordSecretStores(a *inventory.AuthPassword, stores map[string]struct{}) {
	if ref, ok := a.PasswordRef().Get(); ok && ref.IsValid() {
		stores[ref.Store()] = struct{}{}
	}
}

func collectPrivateKeySecretStores(a *inventory.AuthPrivateKey, stores map[string]struct{}) {
	if pb, ok := a.Passphrase().Get(); ok && pb.IsValid() {
		stores[pb.PassphraseRef().Store()] = struct{}{}
	}
}

func collectKbdSecretStores(a *inventory.AuthKeyboardInteractive, stores map[string]struct{}) bool {
	for _, rule := range a.Rules() {
		if !collectRuleSecretStores(rule, stores) {
			return false
		}
	}
	return true
}

func collectCompositeSecretStores(a *inventory.AuthComposite, stores map[string]struct{}) bool {
	for _, sub := range a.Methods() {
		if !collectAuthSecretStores(sub, stores) {
			return false
		}
	}
	return true
}

func collectRuleSecretStores(rule inventory.ChallengeRule, stores map[string]struct{}) bool {
	if rule == nil || !rule.IsValid() {
		return false
	}
	switch r := rule.(type) {
	case *inventory.RuleTOTP:
		if ref := r.TOTPSecretRef(); ref.IsValid() {
			stores[ref.Store()] = struct{}{}
		}
		return true
	case *inventory.RuleSecretRef:
		if ref := r.SecretRef(); ref.IsValid() {
			stores[ref.Store()] = struct{}{}
		}
		return true
	case *inventory.RuleCommand, *inventory.RuleLoginPassword:
		// 无凭据库引用
		return true
	default:
		// fail-closed: 未知变体拒绝放行
		return false
	}
}

// UnlockInteractiveVaults 在脱离前台终端前仅对当前连接目标显式或经默认存储路由引用的已锁定离线口令库执行交互式解锁（ADR-019 D1）：
//   - 若引用存储属于 eng.ControlledStores()，仅检查并按需解锁该存储；
//   - 若引用存储属于已注册非受控后端 knownStores（如 os_keychain / external_helper），零提示跳过；
//   - 否则（未注册别名将由 RouterVault 路由至 defaultStore），直接检查默认受控库（Store:""），
//     当状态查询失败且 !requireExplicitStore 且 "offline" 受控时回退检查/解锁 "offline"；
//   - 任何交互解锁失败（如用户取消或口令错误）均立即向上传播，绝不吞并或重复提示。
func UnlockInteractiveVaults(
	ctx context.Context,
	eng InteractiveVaultEngine,
	interaction ports.InteractionPort,
	spec muxdaemon.HandshakeSpec,
	knownStores []string,
	requireExplicitStore bool,
) error {
	if !spec.InteractiveDetach || interaction == nil || !interaction.CanInteract() || eng == nil {
		return nil
	}
	referencedStores := resolveTargetReferencedStores(ctx, eng, spec)
	if len(referencedStores) == 0 {
		return nil
	}
	return unlockReferencedLockedVaults(ctx, eng, referencedStores, knownStores, requireExplicitStore)
}

func resolveTargetReferencedStores(ctx context.Context, eng InteractiveVaultEngine, spec muxdaemon.HandshakeSpec) []string {
	resolved, rErr := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:              spec.TargetSpec,
		CLIOptions:          spec.CLIOptions,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if rErr != nil {
		return nil
	}
	return CollectReferencedVaultStores(resolved)
}

func unlockReferencedLockedVaults(
	ctx context.Context,
	eng InteractiveVaultEngine,
	stores []string,
	knownStores []string,
	requireExplicitStore bool,
) error {
	controlled := eng.ControlledStores()
	checked := make(map[string]bool)
	tryUnlock := func(storeName string) (bool, error) {
		if checked[storeName] {
			return true, nil
		}
		st, sErr := eng.VaultStatus(ctx, engine.VaultOpRequest{Store: storeName})
		if sErr != nil {
			return false, sErr
		}
		checked[storeName] = true
		if st.State() == ports.VaultStateLocked && st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase && !st.NonInteractive() {
			if err := unlockSingleInteractiveVault(ctx, eng, storeName); err != nil {
				return true, err
			}
		}
		return true, nil
	}

	for _, storeName := range stores {
		if err := unlockSingleStore(ctx, storeName, controlled, knownStores, requireExplicitStore, tryUnlock); err != nil {
			return err
		}
	}
	return nil
}

func unlockSingleStore(
	ctx context.Context,
	storeName string,
	controlled []string,
	knownStores []string,
	requireExplicitStore bool,
	tryUnlock func(string) (bool, error),
) error {
	if storeName != "" && slices.Contains(controlled, storeName) {
		matched, err := tryUnlock(storeName)
		if matched || ctx.Err() != nil {
			return err
		}
		return nil
	}
	if storeName != "" && slices.Contains(knownStores, storeName) {
		return nil
	}
	matched, err := tryUnlock("")
	if matched || ctx.Err() != nil {
		return err
	}
	if !requireExplicitStore && slices.Contains(controlled, "offline") {
		offMatched, offErr := tryUnlock("offline")
		if offMatched || ctx.Err() != nil {
			return offErr
		}
	}
	return nil
}

func unlockSingleInteractiveVault(ctx context.Context, client InteractiveVaultEngine, store string) error {
	titleMsg := i18n.NewMessage(i18n.KeyInteractVaultUnlockTitle)
	bodyMsg := i18n.NewMessage(i18n.KeyInteractVaultMasterPrompt)
	subject := "vault"
	if store != "" {
		subject = store
	}
	prompt, pErr := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      subject,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if pErr != nil {
		return pErr
	}
	return client.VaultUnlockInteractive(ctx, engine.InteractiveVaultOpRequest{Store: store, Prompt: prompt})
}
