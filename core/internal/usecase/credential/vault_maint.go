package credential

import (
	"cmp"
	"context"
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	VaultInspectRequest              = credutil.VaultInspectRequest
	VaultRewrapCallRequest           = credutil.VaultRewrapCallRequest
	VaultRewrapCallResult            = credutil.VaultRewrapCallResult
	VaultReencryptCallRequest        = credutil.VaultReencryptCallRequest
	VaultCloneCallRequest            = credutil.VaultCloneCallRequest
	VaultRestoreCallRequest          = credutil.VaultRestoreCallRequest
	VaultPruneCallRequest            = credutil.VaultPruneCallRequest
	InteractiveVaultRewrapRequest    = credutil.InteractiveVaultRewrapRequest
	InteractiveVaultReencryptRequest = credutil.InteractiveVaultReencryptRequest
)

func (s *Service) InspectVault(ctx context.Context, req VaultInspectRequest) (ports.VaultInspectReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultInspectReport](), err
	}
	params, defaultSum := credutil.StoreGateParams("vault_inspect", resolvedStore)
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	gateReq, err := buildInspectGateRequest("vault_inspect", "", params, req.Risk.OrElse(security.RiskSafe), summary, req.Approver, req.OperationStream)
	if err != nil {
		return algebraic.Zero[ports.VaultInspectReport](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var out ports.VaultInspectReport
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		rep, iErr := maint.Inspect(authCtx)
		if iErr != nil {
			return iErr
		}
		out = rep
		return nil
	})
	return out, err
}

func (s *Service) RewrapVault(
	ctx context.Context,
	req VaultRewrapCallRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (VaultRewrapCallResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return VaultRewrapCallResult{}, err
	}
	if !req.Request.IsValid() {
		return VaultRewrapCallResult{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultRewrapRequest"))
	}
	if err := credutil.ValidateOptionalSecretBox(currentPass, ErrInvalidSecretBox); err != nil {
		return VaultRewrapCallResult{}, err
	}
	if err := credutil.ValidateOptionalSecretBox(newPass, ErrInvalidSecretBox); err != nil {
		return VaultRewrapCallResult{}, err
	}
	params, defaultSum := credutil.StoreGateParams("vault_rewrap", resolvedStore)
	params["target_unlock_mode"] = req.Request.TargetUnlockMode().String()
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_rewrap", params, req.Risk, summary, req.Approver, req.OperationStream,
		func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
			return s.execRewrapAndSync(authCtx, auth, maint, resolvedStore, req.Request, currentPass, newPass)
		})
}

func (s *Service) RewrapVaultFromBytes(ctx context.Context, req VaultRewrapCallRequest, currentRaw, newRaw []byte) (res VaultRewrapCallResult, err error) {
	err = credutil.WithOptionalSecretBytes(currentRaw, func(curBox *secret.SecretBox) error {
		return credutil.WithOptionalSecretBytes(newRaw, func(newBox *secret.SecretBox) (rErr error) {
			res, rErr = s.RewrapVault(ctx, req, curBox, newBox)
			return rErr
		})
	})
	return res, err
}

func (s *Service) ReencryptVault(
	ctx context.Context,
	req VaultReencryptCallRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (ports.VaultReencryptReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultReencryptReport](), err
	}
	if !req.Request.IsValid() {
		return algebraic.Zero[ports.VaultReencryptReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultReencryptRequest"))
	}
	if err := credutil.ValidateOptionalSecretBox(pass, ErrInvalidSecretBox); err != nil {
		return algebraic.Zero[ports.VaultReencryptReport](), err
	}
	params, defaultSum := credutil.StoreGateParams("vault_reencrypt", resolvedStore)
	params["dry_run"] = strconv.FormatBool(req.Request.DryRun())
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_reencrypt", params, req.Risk, summary, req.Approver, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultReencryptReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, rErr := maint.Reencrypt(authCtx, req.Request, pass)
			return rep, algebraic.None[execution.ExecutionOutcome](), rErr
		})
}

func (s *Service) ReencryptVaultFromBytes(ctx context.Context, req VaultReencryptCallRequest, rawPass []byte) (res ports.VaultReencryptReport, err error) {
	err = credutil.WithOptionalSecretBytes(rawPass, func(passBox *secret.SecretBox) (rErr error) {
		res, rErr = s.ReencryptVault(ctx, req, passBox)
		return rErr
	})
	return res, err
}

func (s *Service) CloneVault(ctx context.Context, req VaultCloneCallRequest) (ports.VaultCloneReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultCloneReport](), err
	}
	if !req.Request.IsValid() {
		return algebraic.Zero[ports.VaultCloneReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultCloneRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_clone", resolvedStore)
	params["dest_dir"], params["overwrite"] = req.Request.DestDir().String(), strconv.FormatBool(req.Request.Overwrite())
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_clone", params, req.Risk, summary, req.Approver, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultCloneReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, cErr := maint.Clone(authCtx, req.Request)
			return rep, algebraic.None[execution.ExecutionOutcome](), cErr
		})
}

func (s *Service) RestoreVault(ctx context.Context, req VaultRestoreCallRequest) (ports.VaultRestoreReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultRestoreReport](), err
	}
	if !req.Request.IsValid() {
		return algebraic.Zero[ports.VaultRestoreReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultRestoreRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_restore", resolvedStore)
	params["source_dir"], params["force"] = req.Request.SourceDir().String(), strconv.FormatBool(req.Request.Force())
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_restore", params, req.Risk, summary, req.Approver, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultRestoreReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, rErr := maint.Restore(authCtx, req.Request)
			return rep, algebraic.None[execution.ExecutionOutcome](), rErr
		})
}

func (s *Service) PruneVault(ctx context.Context, req VaultPruneCallRequest) (ports.VaultPruneReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return algebraic.Zero[ports.VaultPruneReport](), err
	}
	if !req.Request.IsValid() {
		return algebraic.Zero[ports.VaultPruneReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultPruneRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_prune", resolvedStore)
	params["dry_run"] = strconv.FormatBool(req.Request.DryRun())
	summary := cmp.Or(req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_prune", params, req.Risk, summary, req.Approver, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultPruneReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, pErr := maint.Prune(authCtx, req.Request)
			return rep, algebraic.None[execution.ExecutionOutcome](), pErr
		})
}

func (s *Service) resolveVaultMaintenance(
	ctx context.Context,
	store string,
	risk algebraic.Option[security.RiskLevel],
) (ports.VaultControlPort, ports.VaultMaintenancePort, string, error) {
	ctrl, resolvedStore, err := s.validateControlCall(ctx, store, risk)
	if err != nil {
		return nil, nil, "", err
	}
	maint, ok := ctrl.(ports.VaultMaintenancePort)
	if !ok {
		return nil, nil, "", domi18n.WrapSentinel(ports.ErrUnsupported, ErrVaultMaintenanceUnavailable)
	}
	return ctrl, maint, resolvedStore, nil
}

func (s *Service) execRewrapAndSync(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	maint ports.VaultMaintenancePort,
	resolvedStore string,
	req ports.VaultRewrapRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
	rep, err := maint.Rewrap(authCtx, req, currentPass, newPass)
	if err != nil {
		return VaultRewrapCallResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	storeName := cmp.Or(resolvedStore, s.defaultVaultStore)
	res := VaultRewrapCallResult{Report: rep, Store: storeName, ConfigSynced: false}
	if (rep.PreviousUnlockMode() == rep.UnlockMode() && rep.KeyFilePath() == "") || s.configSyncer == nil {
		return res, algebraic.None[execution.ExecutionOutcome](), nil
	}
	if syncErr := s.configSyncer.SyncVaultUnlockMode(authCtx, storeName, rep.UnlockMode(), rep.KeyFilePath()); syncErr != nil {
		unk := ReportOutcomeUnknown(auth, "vault_rewrap_config_sync_failed", syncErr.Error())
		label := cmp.Or(storeName, "default")
		return res, unk, domi18n.WrapS(ErrVaultConfigSyncFailed, syncErr, domi18n.KeyUCCredVaultConfigSyncFailed, domi18n.BoundStr("store", label))
	}
	res.ConfigSynced = true
	return res, algebraic.None[execution.ExecutionOutcome](), nil
}

//xops:syncclosure
func runVaultMaintMutation[T any](
	ctx context.Context,
	s *Service,
	action string,
	params map[string]string,
	risk algebraic.Option[security.RiskLevel],
	summary string,
	approver ports.ApprovalPort,
	stream *events.OperationStream,
	run func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) (T, algebraic.Option[execution.ExecutionOutcome], error),
) (out T, gateErr error) {
	effRisk := credutil.EnforceMinRisk(security.RiskDangerous, risk)
	gateReq, err := buildMutateGateRequest(action, "", params, effRisk, summary, approver, stream)
	if err != nil {
		return out, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var emitter *OpEmitter
	var startedAt time.Time
	var termOutcome algebraic.Option[execution.ExecutionOutcome]
	returnedNormally := false
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, termOutcome, returnedNormally, "vault maintenance panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = s.clock.Now().UTC().Round(0)
		emitter = NewOpEmitter(stream, s.clock, toolCredential, auth.TraceID(), auth.OperationID(), "")
		emitter.EmitStarted(authCtx, security.CapabilityMutate, action, summary)
		var rErr error
		out, termOutcome, rErr = run(authCtx, auth)
		return rErr
	})
	returnedNormally = true
	return out, gateErr
}
