package credential

import (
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

// Vault 6 项维护用例请求、交互请求与结果类型别名（定义下沉至 credutil，对外零破坏重导出）。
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

// InspectVault 经 CapInspect（默认 RiskSafe）鉴权只读体检离线凭据库元数据、KDF 参数、代际与孤儿计数。
func (s *Service) InspectVault(ctx context.Context, req VaultInspectRequest) (ports.VaultInspectReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultInspectReport](), err
	}
	params, defaultSum := credutil.StoreGateParams("vault_inspect", resolvedStore)
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	gateReq, err := buildInspectGateRequest("vault_inspect", "", params, req.Risk.OrElse(security.RiskSafe), summary, req.Approval, req.OperationStream)
	if err != nil {
		return zeroVal[ports.VaultInspectReport](), domi18n.WrapSentinel(ErrInvalidRequest, err)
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

// RewrapVault 经 CapMutate + RiskDangerous 鉴权重写离线凭据库包装密钥；
// 切换解锁模式或密钥文件路径时，在 Rewrap 成功后调用可选 VaultUnlockConfigSyncer 同步持久化配置，
// 配置同步失败时明确返回 ErrVaultConfigSyncFailed 并上报 OutcomeUnknown，绝不虚假宣称同步成功。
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
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_rewrap", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) (VaultRewrapCallResult, algebraic.Option[execution.ExecutionOutcome], error) {
			return s.execRewrapAndSync(authCtx, auth, maint, resolvedStore, req.Request, currentPass, newPass)
		})
}

// RewrapVaultFromBytes 通过 secret.WithBytes 深拷贝并清零非 nil 口令字节后执行 RewrapVault（key_file 模式可传 nil）。
func (s *Service) RewrapVaultFromBytes(ctx context.Context, req VaultRewrapCallRequest, currentRaw, newRaw []byte) (res VaultRewrapCallResult, err error) {
	err = credutil.WithOptionalSecretBytes(currentRaw, func(curBox *secret.SecretBox) error {
		return credutil.WithOptionalSecretBytes(newRaw, func(newBox *secret.SecretBox) (rErr error) {
			res, rErr = s.RewrapVault(ctx, req, curBox, newBox)
			return rErr
		})
	})
	return res, err
}

// ReencryptVault 经 CapMutate + RiskDangerous 鉴权全量轮换离线凭据库 DEK 并重加密全部条目。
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
		return zeroVal[ports.VaultReencryptReport](), err
	}
	if !req.Request.IsValid() {
		return zeroVal[ports.VaultReencryptReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultReencryptRequest"))
	}
	if err := credutil.ValidateOptionalSecretBox(pass, ErrInvalidSecretBox); err != nil {
		return zeroVal[ports.VaultReencryptReport](), err
	}
	params, defaultSum := credutil.StoreGateParams("vault_reencrypt", resolvedStore)
	params["dry_run"] = strconv.FormatBool(req.Request.DryRun())
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_reencrypt", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultReencryptReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, rErr := maint.Reencrypt(authCtx, req.Request, pass)
			return rep, algebraic.None[execution.ExecutionOutcome](), rErr
		})
}

// ReencryptVaultFromBytes 通过 secret.WithBytes 深拷贝并清零非 nil 口令字节后执行 ReencryptVault（key_file 模式可传 nil）。
func (s *Service) ReencryptVaultFromBytes(ctx context.Context, req VaultReencryptCallRequest, rawPass []byte) (res ports.VaultReencryptReport, err error) {
	err = credutil.WithOptionalSecretBytes(rawPass, func(passBox *secret.SecretBox) (rErr error) {
		res, rErr = s.ReencryptVault(ctx, req, passBox)
		return rErr
	})
	return res, err
}

// CloneVault 经 CapMutate + RiskDangerous 鉴权将当前离线凭据库一致性快照克隆至目标目录。
func (s *Service) CloneVault(ctx context.Context, req VaultCloneCallRequest) (ports.VaultCloneReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultCloneReport](), err
	}
	if !req.Request.IsValid() {
		return zeroVal[ports.VaultCloneReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultCloneRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_clone", resolvedStore)
	params["dest_dir"], params["overwrite"] = req.Request.DestDir().String(), strconv.FormatBool(req.Request.Overwrite())
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_clone", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultCloneReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, cErr := maint.Clone(authCtx, req.Request)
			return rep, algebraic.None[execution.ExecutionOutcome](), cErr
		})
}

// RestoreVault 经 CapMutate + RiskDangerous 鉴权从经校验备份源目录恢复离线凭据库。
func (s *Service) RestoreVault(ctx context.Context, req VaultRestoreCallRequest) (ports.VaultRestoreReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultRestoreReport](), err
	}
	if !req.Request.IsValid() {
		return zeroVal[ports.VaultRestoreReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultRestoreRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_restore", resolvedStore)
	params["source_dir"], params["force"] = req.Request.SourceDir().String(), strconv.FormatBool(req.Request.Force())
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_restore", params, req.Risk, summary, req.Approval, req.OperationStream,
		func(authCtx context.Context, _ gate.Authorized[security.CapMutate]) (ports.VaultRestoreReport, algebraic.Option[execution.ExecutionOutcome], error) {
			rep, rErr := maint.Restore(authCtx, req.Request)
			return rep, algebraic.None[execution.ExecutionOutcome](), rErr
		})
}

// PruneVault 经 CapMutate + RiskDangerous 鉴权清理离线凭据库孤儿暂存文件与中断重加密残余（严禁删除活跃 .lock）。
func (s *Service) PruneVault(ctx context.Context, req VaultPruneCallRequest) (ports.VaultPruneReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	_, maint, resolvedStore, err := s.resolveVaultMaintenance(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultPruneReport](), err
	}
	if !req.Request.IsValid() {
		return zeroVal[ports.VaultPruneReport](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultPruneRequest"))
	}
	params, defaultSum := credutil.StoreGateParams("vault_prune", resolvedStore)
	params["dry_run"] = strconv.FormatBool(req.Request.DryRun())
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSum)
	return runVaultMaintMutation(ctx, s, "vault_prune", params, req.Risk, summary, req.Approval, req.OperationStream,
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
	storeName := pickIf(resolvedStore != "", resolvedStore, s.defaultVaultStore)
	res := VaultRewrapCallResult{Report: rep, Store: storeName, ConfigSynced: false}
	if (rep.PreviousUnlockMode() == rep.UnlockMode() && rep.KeyFilePath() == "") || s.configSyncer == nil {
		return res, algebraic.None[execution.ExecutionOutcome](), nil
	}
	if syncErr := s.configSyncer.SyncVaultUnlockMode(authCtx, storeName, rep.UnlockMode(), rep.KeyFilePath()); syncErr != nil {
		unk := ReportOutcomeUnknown(auth, "vault_rewrap_config_sync_failed", syncErr.Error())
		label := pickIf(storeName != "", storeName, "default")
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
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
	run func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) (T, algebraic.Option[execution.ExecutionOutcome], error),
) (out T, gateErr error) {
	effRisk := risk.OrElse(security.RiskDangerous).Join(security.RiskDangerous)
	gateReq, err := buildMutateGateRequest(action, "", params, effRisk, summary, approval, stream)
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
