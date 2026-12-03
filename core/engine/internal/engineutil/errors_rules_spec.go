package engineutil

import (
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// engineErrorRules 声明 10 个核心源包运行期可达哨兵向公开 engineutil.Err* 门面哨兵的确定性映射表：
//   - preserveSrc=false：同义替换，将源哨兵写入 SuppressedSentinels 以消除重复头段；
//   - preserveSrc=true：粗粒度大类上卷（如 ErrNoTargets/ErrAmbiguousTarget/ErrMissingUsername -> ErrInvalidRequest），
//     保留源哨兵完整中英文诊断文案，绝不被 M1/M2 折叠吞噬；
//   - ports.ErrAuditPostWrite 不在此处静态映射至 ErrEngineHalted（由 engine.go:runOpStream 仅在 e.gate.IsHalted() 时动态附加，
//     保留 DirectOperator 非熔断语义）。
func engineErrorRules() []engineErrRule {
	return []engineErrRule{
		// 1. 熔断、关闭与对账
		{src: gate.ErrGateHalted, pub: ErrEngineHalted},
		{src: pool.ErrGateHalted, pub: ErrEngineHalted},
		{src: ports.ErrAuditHalted, pub: ErrEngineHalted},
		{src: gate.ErrReconcilerUnavailable, pub: ErrReconcilerUnavailable},
		{src: pool.ErrPoolClosed, pub: ErrEngineClosed, preserveSrc: true},
		{src: pool.ErrTeardownEscalated, pub: ErrEngineClosed, preserveSrc: true},
		{src: ucobs.ErrProjectionClosed, pub: ErrEngineClosed, preserveSrc: true},

		// 2. 审批、门控授权与作用域升级
		{src: gate.ErrApprovalRequired, pub: ErrApprovalRequired},
		{src: gate.ErrApprovalRejected, pub: ErrApprovalRejected},
		{src: gate.ErrApprovalExpired, pub: ErrApprovalRejected, preserveSrc: true},
		{src: gate.ErrApprovalReplayed, pub: ErrApprovalRejected, preserveSrc: true},
		{src: gate.ErrApprovalMismatch, pub: ErrApprovalRejected, preserveSrc: true},
		{src: gate.ErrApprovalInvalidated, pub: ErrApprovalRejected, preserveSrc: true},
		{src: gate.ErrAuthorizationDenied, pub: ErrAuthorizationDenied},
		{src: ports.ErrPermissionDenied, pub: ErrAuthorizationDenied},
		{src: gate.ErrScopeEscalated, pub: ErrScopeEscalated},
		{src: ucsess.ErrEscalationScopeChanged, pub: ErrScopeEscalated},

		// 3. 凭据库状态
		{src: ports.ErrVaultLocked, pub: ErrVaultLocked},
		{src: ports.ErrSecretNotFound, pub: ErrSecretNotFound},
		{src: ucinv.ErrVaultUnavailable, pub: ErrVaultUnavailable},
		{src: uccred.ErrVaultControlUnavailable, pub: ErrVaultUnavailable},

		// 4. 资产冲突、引用占用与不确定终态
		{src: ports.ErrRevisionConflict, pub: ErrRevisionConflict},
		{src: ucinv.ErrImportConflict, pub: ErrImportConflict},
		{src: ucinv.ErrAssetStillReferenced, pub: ErrStillReferenced},
		{src: ucinv.ErrSecretStillReferenced, pub: ErrStillReferenced},
		{src: uccred.ErrSecretStillReferenced, pub: ErrStillReferenced},
		{src: ucinv.ErrUncertainDurability, pub: ErrUncertainDurability},
		{src: uccred.ErrUncertainDurability, pub: ErrUncertainDurability},
		{src: ucauto.ErrUncertainDurability, pub: ErrUncertainDurability},
		{src: ucinv.ErrCommitOutcomeUnknown, pub: ErrOutcomeUnknown},
		{src: ucinv.ErrEnrollmentUncertain, pub: ErrOutcomeUnknown},
		{src: uccred.ErrSagaUncertain, pub: ErrOutcomeUnknown},
		{src: uccred.ErrVaultConfigSyncFailed, pub: ErrOutcomeUnknown},
		{src: uctrans.ErrUncertainCommit, pub: ErrOutcomeUnknown},
		{src: ucauto.ErrUncertainOutcome, pub: ErrOutcomeUnknown},
		{src: ucobs.ErrUncertainOutcome, pub: ErrOutcomeUnknown},
		{src: ports.ErrNotFound, pub: ErrNotFound},
		{src: ucinv.ErrAssetNotFound, pub: ErrNotFound},
		{src: uctrans.ErrTransferNotFound, pub: ErrNotFound},
		{src: ports.ErrAlreadyExists, pub: ErrAlreadyExists},
		{src: ucinv.ErrAssetAlreadyExists, pub: ErrAlreadyExists},

		// 5. SSH 认证、主机密钥、拨号与 ControlMaster
		{src: ports.ErrAuthFailed, pub: ErrAuthFailed},
		{src: ports.ErrSignerUnavailable, pub: ErrAuthFailed, preserveSrc: true},
		{src: ucinv.ErrNoAuthMethod, pub: ErrAuthFailed, preserveSrc: true},
		{src: ports.ErrHostKeyUnknown, pub: ErrHostKeyUnknown},
		{src: ports.ErrHostKeyMismatch, pub: ErrHostKeyMismatch},
		{src: ports.ErrHostKeyRevoked, pub: ErrHostKeyRevoked},
		{src: ports.ErrDialFailed, pub: ErrDialFailed},
		{src: pool.ErrHopRetired, pub: ErrDialFailed, preserveSrc: true},
		{src: pool.ErrParentEpochChanged, pub: ErrDialFailed, preserveSrc: true},
		{src: ucsess.ErrControlMasterDisabled, pub: ErrControlMasterDisabled},
		{src: ports.ErrMuxUnavailable, pub: ErrMuxUnavailable},
		{src: ucsess.ErrMuxMasterUnavailable, pub: ErrMuxUnavailable},

		// 6. 受管句柄、租约与许可生命周期
		{src: pool.ErrHandleNotFound, pub: ErrHandleNotFound},
		{src: pool.ErrHandleRevoked, pub: ErrHandleRevoked},
		{src: pool.ErrLeaseRevoked, pub: ErrHandleRevoked},
		{src: pool.ErrLeaseExpired, pub: ErrHandleRevoked, preserveSrc: true},
		{src: pool.ErrHandleGenerationMismatch, pub: ErrHandleRevoked, preserveSrc: true},
		{src: gate.ErrPermitRevoked, pub: ErrHandleRevoked, preserveSrc: true},
		{src: ports.ErrHandleExpired, pub: ErrHandleRevoked, preserveSrc: true},
		{src: ucinv.ErrLeaseExpired, pub: ErrHandleRevoked, preserveSrc: true},
		{src: ucsess.ErrPTYClosed, pub: ErrHandleRevoked, preserveSrc: true},

		// 7. 交互能力与用户取消
		{src: ports.ErrInteractionUnavailable, pub: ErrInteractionUnavailable},
		{src: ucinv.ErrInteractionUnavailable, pub: ErrInteractionUnavailable},
		{src: uccred.ErrInteractionUnavailable, pub: ErrInteractionUnavailable},
		{src: ports.ErrInteractionCanceled, pub: ErrInteractionCanceled},

		// 8. 远端文件锚点、补丁、摘要、软链、损坏数据与限额
		{src: ports.ErrRemoteAnchorMismatch, pub: ErrRemoteAnchorMismatch},
		{src: ports.ErrRemoteIsDir, pub: ErrRemoteIsDir},
		{src: ports.ErrNotRegularFile, pub: ErrNotRegularFile},
		{src: uctrans.ErrPatchConflict, pub: ErrPatchConflict},
		{src: uctrans.ErrPatchNoMatch, pub: ErrPatchConflict, preserveSrc: true},
		{src: uctrans.ErrPatchAmbiguous, pub: ErrPatchConflict, preserveSrc: true},
		{src: uctrans.ErrDigestMismatch, pub: ErrDigestMismatch},
		{src: ucinv.ErrKeyFingerprintMismatch, pub: ErrDigestMismatch, preserveSrc: true},
		{src: ports.ErrSymlinkRejected, pub: ErrSymlinkRejected},
		{src: uctrans.ErrSymlinkPolicyDenied, pub: ErrSymlinkRejected},
		{src: ucauto.ErrSymlinkPolicyDenied, pub: ErrSymlinkRejected},
		{src: ucobs.ErrSymlinkPolicyDenied, pub: ErrSymlinkRejected},
		{src: ports.ErrCorruptData, pub: ErrCorruptData},
		{src: uctrans.ErrCorruptJournal, pub: ErrCorruptData},
		{src: ports.ErrSecretVerifyFailed, pub: ErrCorruptData, preserveSrc: true},
		{src: ucobs.ErrScreenshotInvalid, pub: ErrCorruptData, preserveSrc: true},
		{src: ports.ErrLimitExceeded, pub: ErrLimitExceeded},
		{src: gate.ErrPendingLimitExceeded, pub: ErrLimitExceeded, preserveSrc: true},
		{src: pool.ErrPoolCapacityExceeded, pub: ErrLimitExceeded, preserveSrc: true},
		{src: pool.ErrHandleLimitExceeded, pub: ErrLimitExceeded, preserveSrc: true},
		{src: ucinv.ErrProxyJumpDepthExceeded, pub: ErrLimitExceeded, preserveSrc: true},

		// 9. 不支持能力与可选基础设施端口缺席
		{src: ports.ErrUnsupported, pub: ErrUnsupported},
		{src: ucsess.ErrPortUnavailable, pub: ErrUnsupported},
		{src: uctrans.ErrOperatorReadUnavailable, pub: ErrUnsupported},
		{src: uctrans.ErrScopedFSUnavailable, pub: ErrUnsupported},
		{src: uctrans.ErrJournalStoreUnavailable, pub: ErrUnsupported},
		{src: uctrans.ErrRemoteObjectUnsupported, pub: ErrUnsupported, preserveSrc: true},
		{src: uccred.ErrVaultMaintenanceUnavailable, pub: ErrUnsupported},
		{src: uccred.ErrDoctorFixUnavailable, pub: ErrUnsupported},
		{src: uccred.ErrStoreUnavailable, pub: ErrUnsupported, preserveSrc: true},
		{src: ucinv.ErrStoreUnavailable, pub: ErrUnsupported, preserveSrc: true},
		{src: ucinv.ErrKeySignerUnavailable, pub: ErrUnsupported, preserveSrc: true},
		{src: ucauto.ErrOperatorReadUnavailable, pub: ErrUnsupported},
		{src: ucauto.ErrScopedFSUnavailable, pub: ErrUnsupported},
		{src: ucauto.ErrInventoryUnavailable, pub: ErrUnsupported, preserveSrc: true},
		{src: ucauto.ErrUnsupportedAction, pub: ErrUnsupported, preserveSrc: true},
		{src: ucobs.ErrScopedFSUnavailable, pub: ErrUnsupported},
		{src: ucobs.ErrForwarderUnavailable, pub: ErrUnsupported},
		{src: ucobs.ErrPOSIXShellRequired, pub: ErrUnsupported, preserveSrc: true},

		// 10. 配置、枚举与请求参数校验
		{src: gate.ErrInvalidPolicy, pub: ErrInvalidConfig, preserveSrc: true},
		{src: gate.ErrInvalidProfile, pub: ErrInvalidProfile},
		{src: gate.ErrInvalidFallback, pub: ErrInvalidFallback},
		{src: ucsess.ErrInvalidRequestTTY, pub: ErrInvalidRequestTTY},
		{src: ports.ErrInvalidArgument, pub: ErrInvalidRequest},
		{src: ports.ErrInvalidRevision, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ports.ErrInvalidTTYSize, pub: ErrInvalidRequest, preserveSrc: true},
		{src: gate.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: pool.ErrInvalidPlan, pub: ErrInvalidRequest, preserveSrc: true},
		{src: pool.ErrEmptyPlanList, pub: ErrInvalidRequest, preserveSrc: true},
		{src: pool.ErrInvalidHandle, pub: ErrInvalidRequest, preserveSrc: true},
		{src: pool.ErrHandleBindingMismatch, pub: ErrInvalidRequest, preserveSrc: true},
		{src: pool.ErrHandleTypeMismatch, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: ucinv.ErrInvalidTarget, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrAmbiguousTarget, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrMissingUsername, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrUnsupportedOrigin, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrProxyJumpCycle, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucinv.ErrUnknownImportFormat, pub: ErrInvalidRequest, preserveSrc: true},
		{src: uccred.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: uccred.ErrInvalidSecretBox, pub: ErrInvalidRequest, preserveSrc: true},
		{src: uccred.ErrPassphraseConfirmMismatch, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucsess.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: uctrans.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: uctrans.ErrTransferHandleMismatch, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucauto.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: ucauto.ErrNoTargets, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucauto.ErrTemplateRender, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucobs.ErrInvalidRequest, pub: ErrInvalidRequest},
		{src: ucobs.ErrInvalidGUIInput, pub: ErrInvalidRequest, preserveSrc: true},
		{src: ucobs.ErrInvalidLogTarget, pub: ErrInvalidRequest, preserveSrc: true},
	}
}
