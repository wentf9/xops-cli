package credential

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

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
//   - 未指定 store 时，优先向后兼容使用默认 VaultControl；若仅注入 VaultControlRouter 且存在唯一受管存储，
//     则路由至该唯一存储；若存在多个受管存储则返回 ErrInvalidRequest 强制显式指定 Store。
func (s *Service) resolveVaultControl(rawStore string) (ports.VaultControlPort, string, error) {
	store := strings.TrimSpace(rawStore)
	if store != "" {
		return s.resolveNamedVaultControl(store)
	}
	if s.vaultControl != nil {
		return s.vaultControl, "", nil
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

// inspectRoutedVaultControls 逐个检查多库 VaultControlRouter 下的受管凭据库状态，
// 记录逐库 VaultStatus、汇总权威 KnownStores，并按 store 维度隔离锁定/未初始化库的探活跳过策略。
func inspectRoutedVaultControls(
	ctx context.Context,
	router ports.VaultControlRouter,
	defaultCtrl ports.VaultControlPort,
	hasVault bool,
	res *VaultSecretCheckResult,
) vaultDoctorState {
	stores := MergeSortedUniqueStrings(router.ControlledStores(), nil)
	if len(stores) == 0 {
		return checkVaultControlStatus(ctx, defaultCtrl, hasVault, res)
	}
	state := vaultDoctorState{
		unlocked:      hasVault,
		lockedStores:  make(map[string]bool),
		storeStatuses: make(map[string]ports.VaultStatus, len(stores)),
	}
	var known []string
	for _, storeName := range stores {
		known = append(known, storeName)
		ctrl, err := router.ControlFor(storeName)
		if err != nil || ctrl == nil {
			state.lockedStores[storeName] = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
			continue
		}
		st, stErr := ctrl.Status(ctx)
		if stErr != nil {
			state.lockedStores[storeName] = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), stErr)
			continue
		}
		state.storeStatuses[storeName] = st
		known = append(known, st.KnownStores()...)
		recordStoreVaultState(storeName, st, &state, res)
	}
	if len(state.storeStatuses) > 0 {
		res.StoreStatuses = state.storeStatuses
	}
	populatePrimaryVaultStatus(ctx, defaultCtrl, stores, state.storeStatuses, &known, res)
	state.knownStores = MergeSortedUniqueStrings(known, nil)
	return state
}

func recordStoreVaultState(storeName string, st ports.VaultStatus, state *vaultDoctorState, res *VaultSecretCheckResult) {
	switch st.State() {
	case ports.VaultStateUnlocked:
	case ports.VaultStateLocked:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip), nil)
	case ports.VaultStateUninitialized:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityWarn, "vault_uninitialized", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit), nil)
	default:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
	}
}

func populatePrimaryVaultStatus(
	ctx context.Context,
	defaultCtrl ports.VaultControlPort,
	stores []string,
	storeStatuses map[string]ports.VaultStatus,
	known *[]string,
	res *VaultSecretCheckResult,
) {
	if defaultCtrl != nil {
		if st, err := defaultCtrl.Status(ctx); err == nil {
			res.VaultStatus = algebraic.Some(st)
			*known = append(*known, st.KnownStores()...)
		}
		return
	}
	if len(stores) == 1 {
		if st, ok := storeStatuses[stores[0]]; ok {
			res.VaultStatus = algebraic.Some(st)
		}
	}
}
