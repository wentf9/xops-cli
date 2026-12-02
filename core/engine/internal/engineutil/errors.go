// Package engineutil 提供 core/engine 使用的 100% 无状态纯辅助函数与公开请求规格：
// 涵盖公开哨兵错误与分组映射、枚举文本编解码、RequestTTYMode、跨用例请求 DTO、配置字段归一化与事件流辅助。
//
// 本包属 LayerCoreEngine 无环内部叶包（0 sshnet/*、0 sync、0 net、0 状态），
// 构造期协议端口与服务装配归属 core/engine/internal/assembly，生产代码严禁导入 tck 与 sim。
package engineutil

import (
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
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

// 不可变公开规范哨兵错误，由父包 core/engine 只读重导出以保持指针同一性。
var (
	ErrNilContext               = domi18n.Sentinel(domi18n.KeyEngineNilContext)
	ErrInvalidConfig            = domi18n.Sentinel(domi18n.KeyEngineInvalidConfig)
	ErrEngineNotInitialized     = domi18n.Sentinel(domi18n.KeyEngineNotInitialized)
	ErrEngineClosed             = domi18n.Sentinel(domi18n.KeyEngineClosed)
	ErrEngineHalted             = domi18n.Sentinel(domi18n.KeyEngineHalted)
	ErrInvalidRequest           = domi18n.Sentinel(domi18n.KeyEngineInvalidRequest)
	ErrInvalidProfile           = domi18n.Sentinel(domi18n.KeyEngineInvalidProfile)
	ErrInvalidFallback          = domi18n.Sentinel(domi18n.KeyEngineInvalidFallback)
	ErrInvalidRequestTTY        = domi18n.Sentinel(domi18n.KeyEngineInvalidReqTTY)
	ErrReconcilerUnavailable    = domi18n.Sentinel(domi18n.KeyEngineReconcilerUnav)
	ErrVaultUnavailable         = domi18n.Sentinel(domi18n.KeyEngineVaultUnavail)
	ErrMCPServerNotInitialized  = domi18n.Sentinel(domi18n.KeyEngineMCPNotInit)
	ErrProjectionNotInitialized = domi18n.Sentinel(domi18n.KeyEngineProjNotInit)
	ErrApprovalRequired         = domi18n.Sentinel(domi18n.KeyEngineApprovalReq)
	ErrApprovalRejected         = domi18n.Sentinel(domi18n.KeyEngineApprovalReject)
	ErrAuthorizationDenied      = domi18n.Sentinel(domi18n.KeyEngineAuthDenied)
	ErrScopeEscalated           = domi18n.Sentinel(domi18n.KeyEngineScopeEscalated)
	ErrNotFound                 = domi18n.Sentinel(domi18n.KeyEngineNotFound)
	ErrAlreadyExists            = domi18n.Sentinel(domi18n.KeyEngineAlreadyExists)
	ErrRevisionConflict         = domi18n.Sentinel(domi18n.KeyEngineRevisionConf)
	ErrStillReferenced          = domi18n.Sentinel(domi18n.KeyEngineStillReferenced)
	ErrImportConflict           = domi18n.Sentinel(domi18n.KeyEngineImportConflict)
	ErrUncertainDurability      = domi18n.Sentinel(domi18n.KeyEngineUncertainDur)
	ErrOutcomeUnknown           = domi18n.Sentinel(domi18n.KeyEngineOutcomeUnknown)
	ErrVaultLocked              = domi18n.Sentinel(domi18n.KeyEngineVaultLocked)
	ErrSecretNotFound           = domi18n.Sentinel(domi18n.KeyEngineSecretNotFound)
	ErrAuthFailed               = domi18n.Sentinel(domi18n.KeyEngineAuthFailed)
	ErrHostKeyUnknown           = domi18n.Sentinel(domi18n.KeyEngineHostKeyUnknown)
	ErrHostKeyMismatch          = domi18n.Sentinel(domi18n.KeyEngineHostKeyMismatch)
	ErrHostKeyRevoked           = domi18n.Sentinel(domi18n.KeyEngineHostKeyRevoked)
	ErrDialFailed               = domi18n.Sentinel(domi18n.KeyEngineDialFailed)
	ErrControlMasterDisabled    = domi18n.Sentinel(domi18n.KeyEngineMuxDisabled)
	ErrMuxUnavailable           = domi18n.Sentinel(domi18n.KeyEngineMuxUnavailable)
	ErrHandleNotFound           = domi18n.Sentinel(domi18n.KeyEngineHandleNotFound)
	ErrHandleRevoked            = domi18n.Sentinel(domi18n.KeyEngineHandleRevoked)
	ErrInteractionUnavailable   = domi18n.Sentinel(domi18n.KeyEngineInteractUnav)
	ErrInteractionCanceled      = domi18n.Sentinel(domi18n.KeyEngineInteractCancel)
	ErrRemoteAnchorMismatch     = domi18n.Sentinel(domi18n.KeyEngineAnchorMismatch)
	ErrRemoteIsDir              = domi18n.Sentinel(domi18n.KeyEngineRemoteIsDir)
	ErrNotRegularFile           = domi18n.Sentinel(domi18n.KeyEngineNotRegularFile)
	ErrPatchConflict            = domi18n.Sentinel(domi18n.KeyEnginePatchConflict)
	ErrDigestMismatch           = domi18n.Sentinel(domi18n.KeyEngineDigestMismatch)
	ErrSymlinkRejected          = domi18n.Sentinel(domi18n.KeyEngineSymlinkReject)
	ErrCorruptData              = domi18n.Sentinel(domi18n.KeyEngineCorruptData)
	ErrLimitExceeded            = domi18n.Sentinel(domi18n.KeyEngineLimitExceeded)
	ErrUnsupported              = domi18n.Sentinel(domi18n.KeyEngineUnsupported)
	ErrCanonicalizeFailed       = ucinv.ErrCanonicalizeFailed
	ErrAmbiguousTarget          = ucinv.ErrAmbiguousTarget
	ErrEscapeDisconnected       = ucsess.ErrEscapeDisconnected
)

// ZeroVal 返回任意类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// ValidOrZero 在 valid 为 true 时返回 v，否则返回类型 T 的零值。
func ValidOrZero[T any](valid bool, v T) T {
	if !valid {
		return ZeroVal[T]()
	}
	return v
}

// WrapInitErr 将组件装配期底层错误包裹至 ErrInvalidConfig 哨兵链。
func WrapInitErr(component string, err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyEngineInitCompFailed, domi18n.Str("component", component))
}

// WrapCfgFieldErr 将配置字段校验错误包裹至 ErrInvalidConfig 哨兵链。
func WrapCfgFieldErr(field string, err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
}

// MapRes 对 (T, error) 返回值执行门面语义哨兵映射。
func MapRes[T any](v T, err error) (T, error) { return v, MapEngineError(err) }

// NotStartedOutcome 构造启动前失败的不可变 OutcomeNotStarted。
func NotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	out, _ := execution.NewOutcomeNotStarted(phase, code, msg)
	return out
}

// ChallengeReasonParam 将审批挑战原因投影为结构化 domi18n.Param（无效零值失败关闭至默认审批原因）。
func ChallengeReasonParam(valid bool, reasonMsg algebraic.Option[domi18n.Message], reason, key string) domi18n.Param {
	if valid {
		if msg, ok := reasonMsg.Get(); ok && msg.IsValid() {
			return domi18n.Msg(key, msg)
		}
		if reason != "" {
			return domi18n.BoundStr(key, reason)
		}
	}
	return domi18n.Msg(key, domi18n.NewMessage(domi18n.KeyGateReasonApprovalRequired))
}

// RefConflictData 封装从错误链中提取的资产或凭据引用冲突纯数据载荷。
type RefConflictData struct {
	AssetKind  string
	Subject    string
	AssetRefs  []inventory.AssetReference
	SecretRefs []inventory.SecretReference
}

// ExtractRefConflictData 从错误链提取资产反向引用或凭据引用冲突数据。
func ExtractRefConflictData(err error) (RefConflictData, bool) {
	if ae, ok := errors.AsType[*ucinv.AssetReferencedError](err); ok && ae.IsValid() {
		return RefConflictData{AssetKind: ae.AssetKind(), Subject: ae.AssetID(), AssetRefs: ae.References()}, true
	}
	if se, ok := errors.AsType[*ucinv.SecretReferencedError](err); ok && se.IsValid() {
		return RefConflictData{AssetKind: "secret", Subject: se.Subject(), SecretRefs: se.References()}, true
	}
	if ce, ok := errors.AsType[*uccred.SecretReferencedError](err); ok && ce.IsValid() {
		return RefConflictData{AssetKind: "secret", Subject: ce.Ref().String(), SecretRefs: ce.References()}, true
	}
	return RefConflictData{}, false
}

type engineErrRule struct{ src, pub error }

func engineErrorRules() []engineErrRule {
	return []engineErrRule{
		{gate.ErrGateHalted, ErrEngineHalted}, {pool.ErrGateHalted, ErrEngineHalted}, {ports.ErrAuditHalted, ErrEngineHalted},
		{gate.ErrReconcilerUnavailable, ErrReconcilerUnavailable},
		{gate.ErrApprovalRequired, ErrApprovalRequired}, {gate.ErrApprovalRejected, ErrApprovalRejected},
		{gate.ErrAuthorizationDenied, ErrAuthorizationDenied}, {ports.ErrPermissionDenied, ErrAuthorizationDenied},
		{gate.ErrScopeEscalated, ErrScopeEscalated}, {ucsess.ErrEscalationScopeChanged, ErrScopeEscalated},
		{ports.ErrVaultLocked, ErrVaultLocked}, {ports.ErrSecretNotFound, ErrSecretNotFound},
		{ucinv.ErrVaultUnavailable, ErrVaultUnavailable}, {uccred.ErrVaultControlUnavailable, ErrVaultUnavailable},
		{ports.ErrRevisionConflict, ErrRevisionConflict}, {ucinv.ErrImportConflict, ErrImportConflict},
		{ucinv.ErrAssetStillReferenced, ErrStillReferenced}, {ucinv.ErrSecretStillReferenced, ErrStillReferenced}, {uccred.ErrSecretStillReferenced, ErrStillReferenced},
		{ucinv.ErrUncertainDurability, ErrUncertainDurability}, {uccred.ErrUncertainDurability, ErrUncertainDurability}, {ucauto.ErrUncertainDurability, ErrUncertainDurability},
		{ucinv.ErrCommitOutcomeUnknown, ErrOutcomeUnknown}, {ucinv.ErrEnrollmentUncertain, ErrOutcomeUnknown}, {uccred.ErrSagaUncertain, ErrOutcomeUnknown}, {uccred.ErrVaultConfigSyncFailed, ErrOutcomeUnknown},
		{uctrans.ErrUncertainCommit, ErrOutcomeUnknown}, {ucauto.ErrUncertainOutcome, ErrOutcomeUnknown}, {ucobs.ErrUncertainOutcome, ErrOutcomeUnknown},
		{ports.ErrNotFound, ErrNotFound}, {ucinv.ErrAssetNotFound, ErrNotFound}, {uctrans.ErrTransferNotFound, ErrNotFound},
		{ports.ErrAlreadyExists, ErrAlreadyExists}, {ucinv.ErrAssetAlreadyExists, ErrAlreadyExists},
		{ports.ErrAuthFailed, ErrAuthFailed}, {ports.ErrHostKeyUnknown, ErrHostKeyUnknown}, {ports.ErrHostKeyMismatch, ErrHostKeyMismatch},
		{ports.ErrHostKeyRevoked, ErrHostKeyRevoked}, {ports.ErrDialFailed, ErrDialFailed},
		{ports.ErrRemoteAnchorMismatch, ErrRemoteAnchorMismatch}, {ports.ErrRemoteIsDir, ErrRemoteIsDir}, {ports.ErrNotRegularFile, ErrNotRegularFile},
		{uctrans.ErrPatchConflict, ErrPatchConflict}, {uctrans.ErrDigestMismatch, ErrDigestMismatch},
		{ports.ErrSymlinkRejected, ErrSymlinkRejected}, {uctrans.ErrSymlinkPolicyDenied, ErrSymlinkRejected}, {ucauto.ErrSymlinkPolicyDenied, ErrSymlinkRejected}, {ucobs.ErrSymlinkPolicyDenied, ErrSymlinkRejected},
		{ucsess.ErrControlMasterDisabled, ErrControlMasterDisabled}, {ports.ErrMuxUnavailable, ErrMuxUnavailable}, {ucsess.ErrMuxMasterUnavailable, ErrMuxUnavailable},
		{pool.ErrHandleNotFound, ErrHandleNotFound}, {pool.ErrHandleRevoked, ErrHandleRevoked}, {pool.ErrLeaseRevoked, ErrHandleRevoked},
		{ports.ErrInteractionUnavailable, ErrInteractionUnavailable}, {ucinv.ErrInteractionUnavailable, ErrInteractionUnavailable}, {uccred.ErrInteractionUnavailable, ErrInteractionUnavailable},
		{ports.ErrInteractionCanceled, ErrInteractionCanceled},
		{ports.ErrCorruptData, ErrCorruptData}, {uctrans.ErrCorruptJournal, ErrCorruptData}, {ports.ErrLimitExceeded, ErrLimitExceeded},
		{ports.ErrUnsupported, ErrUnsupported}, {ucsess.ErrPortUnavailable, ErrUnsupported}, {uctrans.ErrOperatorReadUnavailable, ErrUnsupported},
		{uccred.ErrVaultMaintenanceUnavailable, ErrUnsupported}, {uccred.ErrDoctorFixUnavailable, ErrUnsupported},
		{uctrans.ErrScopedFSUnavailable, ErrUnsupported}, {uctrans.ErrJournalStoreUnavailable, ErrUnsupported}, {ucauto.ErrOperatorReadUnavailable, ErrUnsupported},
		{ucauto.ErrScopedFSUnavailable, ErrUnsupported}, {ucobs.ErrScopedFSUnavailable, ErrUnsupported}, {ucobs.ErrForwarderUnavailable, ErrUnsupported},
		{ports.ErrInvalidArgument, ErrInvalidRequest}, {ports.ErrInvalidRevision, ErrInvalidRequest}, {ports.ErrInvalidTTYSize, ErrInvalidRequest},
		{ucinv.ErrInvalidRequest, ErrInvalidRequest}, {ucinv.ErrInvalidTarget, ErrInvalidRequest}, {ucinv.ErrAmbiguousTarget, ErrInvalidRequest}, {uccred.ErrInvalidRequest, ErrInvalidRequest},
		{ucsess.ErrInvalidRequest, ErrInvalidRequest}, {uctrans.ErrInvalidRequest, ErrInvalidRequest}, {ucauto.ErrInvalidRequest, ErrInvalidRequest},
		{ucobs.ErrInvalidRequest, ErrInvalidRequest}, {ucobs.ErrInvalidGUIInput, ErrInvalidRequest}, {ucobs.ErrInvalidLogTarget, ErrInvalidRequest},
	}
}

type engineErrGroup struct {
	pub  error
	srcs []error
}

func addEngineErrGroup(groups []engineErrGroup, pub, src error) []engineErrGroup {
	for i := range groups {
		if errors.Is(groups[i].pub, pub) {
			if !slices.ContainsFunc(groups[i].srcs, func(s error) bool { return errors.Is(s, src) && errors.Is(src, s) }) {
				groups[i].srcs = append(groups[i].srcs, src)
			}
			return groups
		}
	}
	return append(groups, engineErrGroup{pub: pub, srcs: []error{src}})
}

// MapEngineError 按目标门面哨兵分组收集全部命中的底层源哨兵（保首次命中序），
// 并逆序经 domi18n.WrapSentinel 封装以完整保留错误链与结构化无损折叠渲染。
func MapEngineError(err error) error {
	if err == nil {
		return nil
	}
	var groups []engineErrGroup
	if ch, isCh := errors.AsType[*gate.ApprovalChallengeError](err); isCh && ch != nil && ch.IsValid() && !errors.Is(err, ErrApprovalRequired) {
		groups = addEngineErrGroup(groups, ErrApprovalRequired, gate.ErrApprovalRequired)
	}
	for _, r := range engineErrorRules() {
		if errors.Is(err, r.src) && !errors.Is(err, r.pub) {
			groups = addEngineErrGroup(groups, r.pub, r.src)
		}
	}
	out := err
	for i := len(groups) - 1; i >= 0; i-- {
		out = domi18n.WrapSentinel(groups[i].pub, out, groups[i].srcs...)
	}
	return out
}
