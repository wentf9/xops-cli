package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// InspectVault 经 CapInspect（默认 RiskSafe）只读体检离线凭据库元数据、KDF 参数、代际与孤儿暂存（ADR-020）。
func (e *Engine) InspectVault(ctx context.Context, req VaultInspectRequest) (VaultInspectReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).InspectVault, req)
}

// RewrapVault 经 CapMutate + RiskDangerous 重写离线凭据库包装密钥（改密、passphrase<->key_file 互切或 KDF 参数升级）。
func (e *Engine) RewrapVault(
	ctx context.Context,
	req VaultRewrapCallRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (VaultRewrapCallResult, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultRewrapCallResult, error) {
		return svc.RewrapVault(c, req, currentPass, newPass)
	})
}

// RewrapVaultFromBytes 经 secret.WithBytes 深拷贝并清零非 nil 口令字节后执行 RewrapVault（仅限非交互/测试路径）。
func (e *Engine) RewrapVaultFromBytes(ctx context.Context, req VaultRewrapCallRequest, currentRaw, newRaw []byte) (VaultRewrapCallResult, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultRewrapCallResult, error) {
		return svc.RewrapVaultFromBytes(c, req, currentRaw, newRaw)
	})
}

// RewrapVaultInteractive 经 InteractionPort 提示口令（零明文留痕）执行 RewrapVault。
func (e *Engine) RewrapVaultInteractive(ctx context.Context, req InteractiveVaultRewrapRequest) (VaultRewrapCallResult, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).RewrapVaultInteractive, req)
}

// ReencryptVault 经 CapMutate + RiskDangerous 全量轮换离线凭据库 DEK 并原子重加密全部条目（ADR-020）。
func (e *Engine) ReencryptVault(
	ctx context.Context,
	req VaultReencryptCallRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (VaultReencryptReport, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultReencryptReport, error) {
		return svc.ReencryptVault(c, req, pass)
	})
}

// ReencryptVaultFromBytes 经 secret.WithBytes 深拷贝并清零非 nil 口令字节后执行 ReencryptVault。
func (e *Engine) ReencryptVaultFromBytes(ctx context.Context, req VaultReencryptCallRequest, rawPass []byte) (VaultReencryptReport, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultReencryptReport, error) {
		return svc.ReencryptVaultFromBytes(c, req, rawPass)
	})
}

// ReencryptVaultInteractive 经 InteractionPort 提示口令（零明文留痕）执行 ReencryptVault。
func (e *Engine) ReencryptVaultInteractive(ctx context.Context, req InteractiveVaultReencryptRequest) (VaultReencryptReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).ReencryptVaultInteractive, req)
}

// CloneVault 经 CapMutate + RiskDangerous 将离线凭据库一致性快照克隆至沙箱目标目录（ADR-020）。
func (e *Engine) CloneVault(ctx context.Context, req VaultCloneCallRequest) (VaultCloneReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).CloneVault, req)
}

// RestoreVault 经 CapMutate + RiskDangerous 从经校验备份源目录恢复离线凭据库（ADR-020）。
func (e *Engine) RestoreVault(ctx context.Context, req VaultRestoreCallRequest) (VaultRestoreReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).RestoreVault, req)
}

// PruneVault 经 CapMutate + RiskDangerous 清理离线凭据库孤儿暂存文件与中断重加密残余（严禁触碰活跃 .lock）。
func (e *Engine) PruneVault(ctx context.Context, req VaultPruneCallRequest) (VaultPruneReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).PruneVault, req)
}

// DoctorFix 经 CapMutate 执行严格 4 类确定性安全修复白名单（DryRun==true 严格零写盘，ADR-020）。
func (e *Engine) DoctorFix(ctx context.Context, req DoctorFixRequest) (DoctorFixReport, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).DoctorFix, req)
}

// UpsertManagedNodeBundle 在单次 CapMutate 与单次 CAS 提交中原子 Upsert Host + Identity + Node（ADR-020）。
func (e *Engine) UpsertManagedNodeBundle(ctx context.Context, req UpsertManagedNodeBundleRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpsertManagedNodeBundle, req)
}

// RememberTarget 在显式 CLI 边界将已验证主机密钥信任的 AdHoc 目标建档为受管节点（支持可选 Profiles 与 IdentityRef，ADR-020 / ADR-021）；
// 零明文密码、拒覆写同名节点，且物理不向 MCP 暴露。
func (e *Engine) RememberTarget(ctx context.Context, req RememberTargetRequest) (RememberTargetResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).RememberTarget, req)
}

// EnrollTOTP 借用原始 Base32 种子 *secret.SecretBox 经 VaultSagaFSM 原子入库并挂载 inventory.RuleTOTP（ADR-020）。
func (e *Engine) EnrollTOTP(
	ctx context.Context,
	req EnrollTOTPRequest,
	//xops:borrowed
	seed *secret.SecretBox,
) (EnrollTOTPResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollTOTPResult, error) {
		return e.inventory.EnrollTOTP(c, req, seed)
	})
}

// EnrollTOTPFromBytes 经 secret.WithBytes 深拷贝并清零原始种子后执行 EnrollTOTP（仅限非交互/测试路径）。
func (e *Engine) EnrollTOTPFromBytes(ctx context.Context, req EnrollTOTPRequest, rawSeed []byte) (EnrollTOTPResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollTOTPResult, error) {
		return e.inventory.EnrollTOTPFromBytes(c, req, rawSeed)
	})
}

// EnrollChallenge 在单次 CAS 提交中向目标 Identity 挂载强类型 ChallengeRule（ADR-020）。
func (e *Engine) EnrollChallenge(ctx context.Context, req EnrollChallengeRequest) (EnrollChallengeResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).EnrollChallenge, req)
}
