package credential

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// CollectLiveVaultKnownStores 查询并聚合单库 VaultControl 与多库 VaultControlRouter 当前声明的全部存储名；
// 任一控制器 ControlFor/Status 失败、返回 nil 或返回无效零值 VaultStatus 均严格失败关闭返错，
// 仅在状态有效后追加 storeName 与 st.KnownStores()，并在返回前按字典序排序去重，供 credential 与 inventory 写路径共享。
func CollectLiveVaultKnownStores(ctx context.Context, ctrl ports.VaultControlPort, router ports.VaultControlRouter) ([]string, error) {
	var out []string
	if ctrl != nil {
		st, err := ctrl.Status(ctx)
		if err != nil {
			return nil, err
		}
		if !st.IsValid() {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyUCDoctorVaultStateInvalid)
		}
		out = append(out, st.KnownStores()...)
	}
	if router != nil {
		routed, err := collectRoutedLiveVaultKnownStores(ctx, router)
		if err != nil {
			return nil, err
		}
		out = append(out, routed...)
	}
	return MergeSortedUniqueStrings(out, nil), nil
}

func collectRoutedLiveVaultKnownStores(ctx context.Context, router ports.VaultControlRouter) ([]string, error) {
	var out []string
	for _, storeName := range MergeSortedUniqueStrings(router.ControlledStores(), nil) {
		c, err := router.ControlFor(storeName)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, ErrVaultControlUnavailable
		}
		st, err := c.Status(ctx)
		if err != nil {
			return nil, err
		}
		if !st.IsValid() {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyUCDoctorVaultStateInvalid)
		}
		out = append(out, storeName)
		out = append(out, st.KnownStores()...)
	}
	return out, nil
}

// resolveAuthoritativeKnownStores 解析服务级权威存储白名单（knownStores ∪ vaultControl ∪ vaultControlRouter）；
// 只要显式配置了 KnownStores（含非 nil 空切片 []string{}）、vaultControl 或 vaultControlRouter 任一权威源，
// authoritative 恒为 true 且绝不回退资产图历史 KnownStores，与 inventory 写路径保持一致。
func (s *Service) resolveAuthoritativeKnownStores(ctx context.Context, baseKnown []string) ([]string, bool, error) {
	if !s.hasKnownStores && s.vaultControl == nil && s.vaultControlRouter == nil {
		return baseKnown, len(baseKnown) > 0, nil
	}
	live, err := CollectLiveVaultKnownStores(ctx, s.vaultControl, s.vaultControlRouter)
	if err != nil {
		return nil, true, err
	}
	return MergeSortedUniqueStrings(s.knownStores, live), true, nil
}

// ControlledStores 返回已注入 VaultControlRouter 注册的受管凭据存储名列表（有序去重防御性副本）；
// 未初始化或未配置路由器时返回 nil。
func (s *Service) ControlledStores() []string {
	if s == nil || !s.valid || s.vaultControlRouter == nil {
		return nil
	}
	return MergeSortedUniqueStrings(s.vaultControlRouter.ControlledStores(), nil)
}

// resolveVaultControl 按可选目标 store 名解析对应的 VaultControlPort（严格失败关闭）：
//   - 指定非空 store 时，仅经 VaultControlRouter.ControlFor(store) 路由，绝不静默回退至默认单库控制器；
//   - 未指定 store 时，优先向后兼容使用默认 VaultControl；若 RequireExplicitVaultStore 为 true 则直接要求显式 Store；
//   - 否则若仅注入 VaultControlRouter 且存在唯一受管存储，路由至该唯一存储；若存在多个受管存储则返回 ErrInvalidRequest 强制显式指定 Store。
func (s *Service) resolveVaultControl(rawStore string) (ports.VaultControlPort, string, error) {
	store := strings.TrimSpace(rawStore)
	if store != "" {
		return s.resolveNamedVaultControl(store)
	}
	if s.vaultControl != nil {
		return s.vaultControl, "", nil
	}
	if s.requireExplicitVaultStore {
		return nil, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Store"))
	}
	if s.vaultControlRouter == nil {
		return nil, "", ErrVaultControlUnavailable
	}
	stores := MergeSortedUniqueStrings(s.vaultControlRouter.ControlledStores(), nil)
	switch len(stores) {
	case 0:
		return nil, "", ErrVaultControlUnavailable
	case 1:
		ctrl, err := s.vaultControlRouter.ControlFor(stores[0])
		if err != nil {
			return nil, "", err
		}
		if ctrl == nil {
			return nil, "", ErrVaultControlUnavailable
		}
		return ctrl, stores[0], nil
	default:
		return nil, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Store"))
	}
}

func (s *Service) resolveNamedVaultControl(store string) (ports.VaultControlPort, string, error) {
	if s.vaultControlRouter == nil {
		if s.vaultControl == nil {
			return nil, "", ErrVaultControlUnavailable
		}
		return nil, "", domi18n.EF(ErrVaultControlUnavailable, domi18n.KeyUCCredStoreUnknown, domi18n.BoundStr("store", store))
	}
	ctrl, err := s.vaultControlRouter.ControlFor(store)
	if err != nil {
		return nil, "", err
	}
	if ctrl == nil {
		return nil, "", ErrVaultControlUnavailable
	}
	return ctrl, store, nil
}

func (s *Service) runKeyFileControl(ctx context.Context, action string, req VaultControlRequest, isInit bool) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	return s.runVaultControlMutation(ctx, action, resolvedStore, req, func(authCtx context.Context) error {
		st, stErr := ctrl.Status(authCtx)
		if stErr != nil {
			return stErr
		}
		if st.EffectiveUnlockMode() != ports.VaultUnlockModeKeyFile {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", action), domi18n.Str("state", st.EffectiveUnlockMode().String()))
		}
		if isInit {
			return ctrl.Init(authCtx, nil)
		}
		return ctrl.Unlock(authCtx, nil)
	})
}

func (s *Service) runInteractiveVaultControl(ctx context.Context, action string, req InteractiveVaultControlRequest, isInit bool) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateInteractiveControlCall(ctx, req, isInit)
	if err != nil {
		return err
	}
	ctrlReq := VaultControlRequest{
		Store:           req.Store,
		ScopeSummary:    req.ScopeSummary,
		Risk:            req.Risk,
		Approval:        req.Approval,
		OperationStream: req.OperationStream,
	}
	return s.runVaultControlMutation(ctx, action, resolvedStore, ctrlReq, func(authCtx context.Context) error {
		st, stErr := ctrl.Status(authCtx)
		if stErr != nil {
			return stErr
		}
		switch st.EffectiveUnlockMode() {
		case ports.VaultUnlockModeKeyFile:
			if isInit {
				return ctrl.Init(authCtx, nil)
			}
			return ctrl.Unlock(authCtx, nil)
		case ports.VaultUnlockModePassphrase:
			return s.runPassphraseInteractiveControl(authCtx, ctrl, st, req, isInit)
		default:
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "UnlockMode"))
		}
	})
}

func (s *Service) runPassphraseInteractiveControl(
	authCtx context.Context,
	ctrl ports.VaultControlPort,
	st ports.VaultStatus,
	req InteractiveVaultControlRequest,
	isInit bool,
) error {
	if isInit && st.State() != ports.VaultStateUninitialized {
		return ports.ErrAlreadyExists
	}
	if !isInit && st.State() == ports.VaultStateUninitialized {
		return ports.ErrNotFound
	}
	if st.NonInteractive() {
		return domi18n.WrapS(ErrInteractionUnavailable, ports.ErrInteractionUnavailable, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "prompt_passphrase"), domi18n.Str("state", "non_interactive"))
	}
	if s.interaction == nil || !s.interaction.CanInteract() {
		return domi18n.WrapSentinel(ErrInteractionUnavailable, ports.ErrInteractionUnavailable)
	}
	timeoutOpt := st.PromptTimeout()
	if isInit {
		return s.promptSecretBounded(authCtx, timeoutOpt, req.Prompt, func(first *secret.SecretBox) error {
			if confirmReq, hasConfirm := req.ConfirmPrompt.Get(); hasConfirm {
				return s.confirmAndInitVault(authCtx, ctrl, timeoutOpt, confirmReq, first)
			}
			return ctrl.Init(authCtx, first)
		})
	}
	return s.promptSecretBounded(authCtx, timeoutOpt, req.Prompt, func(pass *secret.SecretBox) error {
		return ctrl.Unlock(authCtx, pass)
	})
}

func (s *Service) confirmAndInitVault(
	authCtx context.Context,
	ctrl ports.VaultControlPort,
	timeoutOpt algebraic.Option[algebraic.Duration],
	confirmReq ports.SecretPromptRequest,
	//xops:borrowed
	first *secret.SecretBox,
) error {
	return s.promptSecretBounded(authCtx, timeoutOpt, confirmReq, func(second *secret.SecretBox) error {
		if !first.Equal(second) {
			return ErrPassphraseConfirmMismatch
		}
		return ctrl.Init(authCtx, first)
	})
}

// checkInteractiveSagaStorePolicy 在交互式 VaultSaga 弹窗前检查目标存储是否存在受管控制器；
// 若目标存储声明 NonInteractive==true 则 fail-closed 拦截提示，否则返回其可选 PromptTimeout。
func (s *Service) checkInteractiveSagaStorePolicy(authCtx context.Context, storeName string) (algebraic.Option[algebraic.Duration], error) {
	ctrl, err := s.lookupOptionalStoreControl(storeName)
	if err != nil || ctrl == nil {
		return algebraic.None[algebraic.Duration](), err
	}
	st, stErr := ctrl.Status(authCtx)
	if stErr != nil {
		return algebraic.None[algebraic.Duration](), stErr
	}
	if st.NonInteractive() {
		return algebraic.None[algebraic.Duration](), domi18n.WrapS(ErrInteractionUnavailable, ports.ErrInteractionUnavailable, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "prompt_secret"), domi18n.Str("state", "non_interactive"))
	}
	return st.PromptTimeout(), nil
}

func (s *Service) lookupOptionalStoreControl(storeName string) (ports.VaultControlPort, error) {
	if s.vaultControlRouter != nil {
		ctrl, err := s.vaultControlRouter.ControlFor(storeName)
		if errors.Is(err, ports.ErrNotFound) {
			return nil, nil
		}
		return ctrl, err
	}
	return s.vaultControl, nil
}

// promptSecretBounded 在可选 PromptTimeout 约束下调用 InteractionPort.PromptSecret 借出 *secret.SecretBox：
// 仅对用户输入等待期施加基于可注入 Clock.NewTimer + conc.RunScoped 的有界超时（0 time.Sleep、0 裸 go）；
// 一旦进入 fn(box) 立即停表并以未绑短超时的外层 ctx 执行后续 KDF / Unlock / Saga，绝不截断慢密码学运算。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) promptSecretBounded(
	ctx context.Context,
	timeoutOpt algebraic.Option[algebraic.Duration],
	prompt ports.SecretPromptRequest,
	fn func(box *secret.SecretBox) error,
) error {
	d, hasTimeout := timeoutOpt.Get()
	if !hasTimeout || !d.IsPositive() {
		return s.interaction.PromptSecret(ctx, prompt, func(box *secret.SecretBox) error { return fn(box) })
	}
	promptCtx, cancelPrompt := context.WithCancelCause(ctx)
	defer cancelPrompt(nil)
	var enteredCB, timedOut atomic.Bool
	inputDone := make(chan struct{})
	var closeOnce sync.Once
	markDone := func() { closeOnce.Do(func() { close(inputDone) }) }

	var promptErr error
	runErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		// 先于 PromptSecret 同步注册 Clock.NewTimer，保证 SimClock.Advance 确定性无竞态触发。
		tm := s.clock.NewTimer(d.Std())
		if gErr := n.Go(func(tCtx context.Context) error {
			return watchPromptTimer(tCtx, tm, inputDone, &enteredCB, &timedOut, cancelPrompt)
		}); gErr != nil {
			tm.Stop()
			return gErr
		}
		promptErr = s.interaction.PromptSecret(promptCtx, prompt, func(box *secret.SecretBox) error {
			enteredCB.Store(true)
			markDone()
			return fn(box)
		})
		markDone()
		return nil
	})
	if !enteredCB.Load() && timedOut.Load() {
		return context.DeadlineExceeded
	}
	if promptErr != nil {
		return promptErr
	}
	return runErr
}

func watchPromptTimer(
	tCtx context.Context,
	tm ports.Timer,
	inputDone <-chan struct{},
	enteredCB, timedOut *atomic.Bool,
	cancelPrompt context.CancelCauseFunc,
) error {
	defer tm.Stop()
	select {
	case <-tm.C():
		if !enteredCB.Load() {
			timedOut.Store(true)
			cancelPrompt(context.DeadlineExceeded)
		}
	case <-inputDone:
	case <-tCtx.Done():
	}
	return nil
}

// inspectRoutedVaultControls 逐个检查多库 VaultControlRouter 下的受管凭据库状态，
// 记录逐库 VaultStatus、汇总权威 KnownStores，并按 store 维度隔离锁定/未初始化库的探活跳过策略；
// 空路由器（len(stores)==0 && defaultCtrl==nil）亦置 liveAuthoritative=true 防止静默回退陈旧图白名单，
// 任一受管库或独立 defaultCtrl 查询失败或返回无效状态时均记 Error 并置 statusFailed=true。
func inspectRoutedVaultControls(
	ctx context.Context,
	router ports.VaultControlRouter,
	defaultCtrl ports.VaultControlPort,
	hasVault bool,
	res *VaultSecretCheckResult,
) vaultDoctorState {
	stores := MergeSortedUniqueStrings(router.ControlledStores(), nil)
	if len(stores) == 0 {
		state := checkVaultControlStatus(ctx, defaultCtrl, hasVault, res)
		if defaultCtrl == nil {
			state.liveAuthoritative = true
		}
		return state
	}
	state := vaultDoctorState{
		unlocked:          hasVault,
		liveAuthoritative: true,
		lockedStores:      make(map[string]bool),
		storeStatuses:     make(map[string]ports.VaultStatus, len(stores)),
	}
	var known []string
	for _, storeName := range stores {
		known = append(known, storeName)
		ctrl, err := router.ControlFor(storeName)
		if err != nil || ctrl == nil {
			state.lockedStores[storeName] = true
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
			continue
		}
		st, stErr := ctrl.Status(ctx)
		if stErr != nil {
			state.lockedStores[storeName] = true
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), stErr)
			continue
		}
		if recordStoreVaultState(storeName, st, &state, res) {
			state.storeStatuses[storeName] = st
			known = append(known, st.KnownStores()...)
		}
	}
	if len(state.storeStatuses) > 0 {
		res.StoreStatuses = state.storeStatuses
	}
	populatePrimaryVaultStatus(ctx, defaultCtrl, stores, state.storeStatuses, &known, &state, res)
	state.knownStores = MergeSortedUniqueStrings(known, nil)
	return state
}

func recordStoreVaultState(storeName string, st ports.VaultStatus, state *vaultDoctorState, res *VaultSecretCheckResult) bool {
	switch st.State() {
	case ports.VaultStateUnlocked:
		return true
	case ports.VaultStateLocked:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip), nil)
		return true
	case ports.VaultStateUninitialized:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityWarn, "vault_uninitialized", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit), nil)
		return true
	default:
		state.lockedStores[storeName] = true
		state.statusFailed = true
		appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
		return false
	}
}

func populatePrimaryVaultStatus(
	ctx context.Context,
	defaultCtrl ports.VaultControlPort,
	stores []string,
	storeStatuses map[string]ports.VaultStatus,
	known *[]string,
	state *vaultDoctorState,
	res *VaultSecretCheckResult,
) {
	if defaultCtrl != nil {
		st, err := defaultCtrl.Status(ctx)
		if err != nil {
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
			return
		}
		if !st.IsValid() {
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
			return
		}
		res.VaultStatus = algebraic.Some(st)
		*known = append(*known, st.KnownStores()...)
		return
	}
	if len(stores) == 1 {
		if st, ok := storeStatuses[stores[0]]; ok {
			res.VaultStatus = algebraic.Some(st)
		}
	}
}
