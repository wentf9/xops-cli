package credential

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func CollectLiveVaultKnownStores(ctx context.Context, ctrl ports.VaultControlPort, router ports.VaultControlRouter) ([]string, error) {
	return credutil.CollectLiveVaultKnownStores(ctx, ctrl, router, ErrVaultControlUnavailable)
}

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

func (s *Service) ControlledStores() []string {
	if s == nil || !s.valid || s.vaultControlRouter == nil {
		return nil
	}
	return MergeSortedUniqueStrings(s.vaultControlRouter.ControlledStores(), nil)
}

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
		Approver:        req.Approver,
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

//xops:syncclosure
//xops:borrowed
func (s *Service) promptSecretBounded(
	ctx context.Context,
	timeoutOpt algebraic.Option[algebraic.Duration],
	prompt ports.SecretPromptRequest,
	fn func(box *secret.SecretBox) error,
) error {
	return credutil.PromptSecretBounded(ctx, s.clock, s.interaction, timeoutOpt, prompt, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (s *Service) EnsureVaultUnlockedInteractive(ctx context.Context, storeName string) error {
	return s.EnsureVaultUnlockedInteractiveWithApprover(ctx, storeName, nil)
}

func (s *Service) EnsureVaultUnlockedInteractiveWithApprover(ctx context.Context, storeName string, approver ports.ApprovalPort) error {
	store := strings.TrimSpace(storeName)
	st, err := s.Status(ctx, StatusRequest{Store: store, Approver: approver})
	if err != nil {
		return err
	}
	switch st.State() {
	case ports.VaultStateUnlocked:
		return nil
	case ports.VaultStateLocked:
		return s.unlockLockedVaultInteractive(ctx, store, st, approver)
	case ports.VaultStateUninitialized:
		return domi18n.EF(ports.ErrNotFound, domi18n.KeyUCDoctorVaultUninit)
	default:
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyUCDoctorVaultStateInvalid)
	}
}

func (s *Service) unlockLockedVaultInteractive(ctx context.Context, store string, st ports.VaultStatus, approver ports.ApprovalPort) error {
	summary := "vault unlock"
	if store != "" {
		summary = "vault unlock store=" + store
	}
	if st.EffectiveUnlockMode() == ports.VaultUnlockModeKeyFile {
		return s.UnlockWithKeyFile(ctx, VaultControlRequest{
			Store:        store,
			ScopeSummary: summary,
			Approver:     approver,
		})
	}
	if s.interaction == nil || !s.interaction.CanInteract() {
		return domi18n.WrapSentinel(ErrInteractionUnavailable, ports.ErrInteractionUnavailable)
	}
	if st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase && st.NonInteractive() {
		return domi18n.WrapS(ErrInteractionUnavailable, ports.ErrInteractionUnavailable, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "prompt_passphrase"), domi18n.Str("state", "non_interactive"))
	}
	subject := cmp.Or(store, s.defaultVaultStore, "vault")
	titleMsg := domi18n.NewMessage(domi18n.KeyUCCredVaultUnlockTitle)
	bodyMsg := domi18n.NewMessage(domi18n.KeyUCCredVaultUnlockPrompt, domi18n.BoundStr("store", subject))
	prompt, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      subject,
		AllowEmpty:   false,
		AllowAskpass: false,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return s.UnlockInteractive(ctx, InteractiveVaultControlRequest{
		Store:        store,
		Prompt:       prompt,
		ScopeSummary: summary,
		Approver:     approver,
	})
}

func (s *Service) EnsureStoreUnlockedIfInteractiveControlled(ctx context.Context, storeName string, approver ports.ApprovalPort) error {
	if s == nil || !s.valid || s.interaction == nil || !s.interaction.CanInteract() {
		return nil
	}
	if s.gate.Profile() == gate.PolicyProfileStrictAgent {
		return nil
	}
	if s.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	st, targetStore, matched, err := s.lookupControlledStoreStatusForInteractiveUnlock(ctx, strings.TrimSpace(storeName))
	if err != nil || !matched || !isInteractivePassphraseLocked(st) {
		return err
	}
	return s.EnsureVaultUnlockedInteractiveWithApprover(ctx, targetStore, approver)
}

func isInteractivePassphraseLocked(st ports.VaultStatus) bool {
	return st.IsValid() &&
		st.State() == ports.VaultStateLocked &&
		st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase &&
		!st.NonInteractive()
}

func (s *Service) lookupControlledStoreStatusForInteractiveUnlock(ctx context.Context, store string) (ports.VaultStatus, string, bool, error) {
	if store == "" {
		return s.lookupDefaultControlledStoreStatus(ctx)
	}
	return s.lookupNamedControlledStoreStatus(ctx, store)
}

func (s *Service) lookupDefaultControlledStoreStatus(ctx context.Context) (ports.VaultStatus, string, bool, error) {
	if s.defaultVaultStore != "" {
		return s.lookupNamedControlledStoreStatus(ctx, s.defaultVaultStore)
	}
	if s.vaultControlRouter != nil {
		controlled := s.ControlledStores()
		if len(controlled) == 1 && !s.requireExplicitVaultStore {
			return s.lookupNamedControlledStoreStatus(ctx, controlled[0])
		}
		if len(controlled) > 0 || s.vaultControl == nil {
			return algebraic.Zero[ports.VaultStatus](), "", false, nil
		}
	}
	if s.vaultControl == nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, nil
	}
	st, err := s.vaultControl.Status(ctx)
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, err
	}
	return st, "", true, nil
}

func (s *Service) lookupNamedControlledStoreStatus(ctx context.Context, store string) (ports.VaultStatus, string, bool, error) {
	if s.vaultControlRouter != nil {
		if controlled := s.ControlledStores(); len(controlled) > 0 {
			return s.lookupRouterControlledStoreStatus(ctx, store, controlled)
		}
		if s.vaultControl == nil {
			return algebraic.Zero[ports.VaultStatus](), "", false, nil
		}
	}
	return s.lookupSingleControlledStoreStatus(ctx, store)
}

func (s *Service) lookupRouterControlledStoreStatus(ctx context.Context, store string, controlled []string) (ports.VaultStatus, string, bool, error) {
	if !slices.Contains(controlled, store) {
		return algebraic.Zero[ports.VaultStatus](), "", false, nil
	}
	ctrl, err := s.vaultControlRouter.ControlFor(store)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return algebraic.Zero[ports.VaultStatus](), "", false, nil
		}
		return algebraic.Zero[ports.VaultStatus](), "", false, err
	}
	if ctrl == nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, nil
	}
	st, err := ctrl.Status(ctx)
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, err
	}
	return st, store, true, nil
}

func (s *Service) lookupSingleControlledStoreStatus(ctx context.Context, store string) (ports.VaultStatus, string, bool, error) {
	if s.vaultControl == nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, nil
	}
	st, err := s.vaultControl.Status(ctx)
	if err != nil {
		return algebraic.Zero[ports.VaultStatus](), "", false, err
	}
	known := st.KnownStores()
	matched := slices.Contains(known, store) || (len(known) == 0 && (s.defaultVaultStore == "" || s.defaultVaultStore == store))
	if !matched {
		return algebraic.Zero[ports.VaultStatus](), "", false, nil
	}
	return st, "", true, nil
}
