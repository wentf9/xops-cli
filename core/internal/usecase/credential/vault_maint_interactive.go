package credential

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// RewrapVaultInteractive 经 CapMutate + RiskDangerous 鉴权，按当前与目标解锁模式自动决定是否交互采密并执行 Rewrap。
func (s *Service) RewrapVaultInteractive(ctx context.Context, req InteractiveVaultRewrapRequest) (VaultRewrapCallResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return VaultRewrapCallResult{}, err
	}
	if err := credutil.ValidateInteractiveRewrapPrompts(req); err != nil {
		return VaultRewrapCallResult{}, err
	}
	params, defaultSum := credutil.StoreGateParams("vault_rewrap", resolvedStore)
	params["target_unlock_mode"] = req.Request.TargetUnlockMode().String()
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_rewrap", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
			return s.runInteractiveRewrapInGate(authCtx, auth, ctrl, maint, resolvedStore, req)
		})
}

// ReencryptVaultInteractive 经 CapMutate + RiskDangerous 鉴权，按当前解锁模式自动路由无头 key_file 或交互采密执行 Reencrypt。
func (s *Service) ReencryptVaultInteractive(ctx context.Context, req InteractiveVaultReencryptRequest) (ports.VaultReencryptReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultReencryptReport](), err
	}
	if !req.Request.IsValid() {
		return zeroVal[ports.VaultReencryptReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultReencryptRequest"))
	}
	if p, ok := req.Prompt.Get(); ok && !p.IsValid() {
		return zeroVal[ports.VaultReencryptReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Prompt"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_reencrypt", resolvedStore)
	params["dry_run"] = strconv.FormatBool(req.Request.DryRun())
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_reencrypt", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultReencryptReport, algebraic.Option[execution.ExecutionOutcome], error) {
			return s.runInteractiveReencryptInGate(authCtx, ctrl, maint, req)
		})
}

func (s *Service) runInteractiveRewrapInGate(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	ctrl ports.VaultControlPort,
	maint ports.VaultMaintenancePort,
	resolvedStore string,
	req InteractiveVaultRewrapRequest,
) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
	st, err := ctrl.Status(authCtx)
	if err != nil {
		return VaultRewrapCallResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	needCur := st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase
	needNew := req.Request.TargetUnlockMode() == ports.VaultUnlockModePassphrase
	if (needCur || needNew) && (st.NonInteractive() || s.interaction == nil || !s.interaction.CanInteract()) {
		return VaultRewrapCallResult{}, algebraic.None[execution.ExecutionOutcome](), domi18n.WrapSentinel(ErrInteractionUnavailable, ports.ErrInteractionUnavailable)
	}
	timeoutOpt := st.PromptTimeout()
	if !needCur {
		return s.promptNewAndRewrap(authCtx, auth, maint, resolvedStore, timeoutOpt, req, nil, needNew)
	}
	curPrompt, ok := req.CurrentPrompt.Get()
	if !ok {
		return VaultRewrapCallResult{}, algebraic.None[execution.ExecutionOutcome](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "CurrentPrompt"))
	}
	var out VaultRewrapCallResult
	var unk algebraic.Option[execution.ExecutionOutcome]
	err = s.promptSecretBounded(authCtx, timeoutOpt, curPrompt, func(curBox *secret.SecretBox) (pErr error) {
		out, unk, pErr = s.promptNewAndRewrap(authCtx, auth, maint, resolvedStore, timeoutOpt, req, curBox, needNew)
		return pErr
	})
	return out, unk, err
}

func (s *Service) promptNewAndRewrap(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	maint ports.VaultMaintenancePort,
	resolvedStore string,
	timeoutOpt algebraic.Option[algebraic.Duration],
	req InteractiveVaultRewrapRequest,
	//xops:borrowed
	curBox *secret.SecretBox,
	needNew bool,
) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
	if !needNew {
		return s.execRewrapAndSync(authCtx, auth, maint, resolvedStore, req.Request, curBox, nil)
	}
	newPrompt, ok := req.NewPrompt.Get()
	if !ok {
		return VaultRewrapCallResult{}, algebraic.None[execution.ExecutionOutcome](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "NewPrompt"))
	}
	var out VaultRewrapCallResult
	var unk algebraic.Option[execution.ExecutionOutcome]
	err := s.promptSecretBounded(authCtx, timeoutOpt, newPrompt, func(newBox *secret.SecretBox) (pErr error) {
		if confirmReq, hasConfirm := req.ConfirmNewPrompt.Get(); hasConfirm {
			return s.promptSecretBounded(authCtx, timeoutOpt, confirmReq, func(second *secret.SecretBox) error {
				if !newBox.Equal(second) {
					return ErrPassphraseConfirmMismatch
				}
				out, unk, pErr = s.execRewrapAndSync(authCtx, auth, maint, resolvedStore, req.Request, curBox, newBox)
				return pErr
			})
		}
		out, unk, pErr = s.execRewrapAndSync(authCtx, auth, maint, resolvedStore, req.Request, curBox, newBox)
		return pErr
	})
	return out, unk, err
}

func (s *Service) runInteractiveReencryptInGate(
	authCtx context.Context,
	ctrl ports.VaultControlPort,
	maint ports.VaultMaintenancePort,
	req InteractiveVaultReencryptRequest,
) (ports.VaultReencryptReport, algebraic.Option[execution.ExecutionOutcome], error) {
	st, err := ctrl.Status(authCtx)
	if err != nil {
		return zeroVal[ports.VaultReencryptReport](), algebraic.None[execution.ExecutionOutcome](), err
	}
	if st.EffectiveUnlockMode() == ports.VaultUnlockModeKeyFile {
		rep, rErr := maint.Reencrypt(authCtx, req.Request, nil)
		return rep, algebraic.None[execution.ExecutionOutcome](), rErr
	}
	if st.NonInteractive() || s.interaction == nil || !s.interaction.CanInteract() {
		return zeroVal[ports.VaultReencryptReport](), algebraic.None[execution.ExecutionOutcome](), domi18n.WrapSentinel(ErrInteractionUnavailable, ports.ErrInteractionUnavailable)
	}
	prompt, ok := req.Prompt.Get()
	if !ok {
		return zeroVal[ports.VaultReencryptReport](), algebraic.None[execution.ExecutionOutcome](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Prompt"))
	}
	var rep ports.VaultReencryptReport
	err = s.promptSecretBounded(authCtx, st.PromptTimeout(), prompt, func(passBox *secret.SecretBox) (rErr error) {
		rep, rErr = maint.Reencrypt(authCtx, req.Request, passBox)
		return rErr
	})
	return rep, algebraic.None[execution.ExecutionOutcome](), err
}
