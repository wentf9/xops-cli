package credutil

import (
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// BuildSagaGateParams 构造 VaultSaga 门控绑定参数（仅含非敏感引用或存储名，绝不含明文）。
func BuildSagaGateParams(newRef secret.Ref, targetStore string, oldRef algebraic.Option[secret.Ref]) map[string]string {
	params := make(map[string]string, 2)
	if newRef.IsValid() {
		params["new_ref"] = newRef.String()
	} else {
		params["target_store"] = targetStore
	}
	if old, ok := oldRef.Get(); ok {
		params["old_ref"] = old.String()
	}
	return params
}

// WrapSagaTerminalError 按终态哨兵、状态机原因文本与底层根因构造保留结构化链路的终态错误。
func WrapSagaTerminalError(sentinel error, reason string, cause error) error {
	if cause != nil {
		if reason != "" && !strings.Contains(cause.Error(), reason) {
			return domi18n.WrapSentinelDetail(sentinel, cause, reason)
		}
		return domi18n.WrapSentinel(sentinel, cause)
	}
	if reason != "" {
		return domi18n.WrapSentinelDetail(sentinel, nil, reason)
	}
	return sentinel
}

// ClassifyVaultWriteError 按 fail-closed 原则分类 PutAndVerify 失败：仅确定未生效错误归类 NotApplied，其余归类 OutcomeUnknown。
func ClassifyVaultWriteError(err error) fsm.SideEffectOutcome {
	switch {
	case errors.Is(err, ports.ErrVaultLocked), errors.Is(err, ports.ErrInvalidArgument), errors.Is(err, ports.ErrPermissionDenied),
		errors.Is(err, ports.ErrAlreadyExists), errors.Is(err, ports.ErrLimitExceeded), errors.Is(err, ports.ErrSecretVerifyFailed):
		return fsm.SideEffectFailedNotApplied
	default:
		return fsm.SideEffectOutcomeUnknown
	}
}

// ClassifyReadbackError 按 fail-closed 原则分类回读核验失败结果。
func ClassifyReadbackError(err error) fsm.SideEffectOutcome {
	if errors.Is(err, ports.ErrSecretNotFound) || errors.Is(err, ports.ErrSecretVerifyFailed) || errors.Is(err, ports.ErrCorruptData) {
		return fsm.SideEffectFailedNotApplied
	}
	return fsm.SideEffectOutcomeUnknown
}

// ClassifyVerifyHookError 将 CommitConfigCAS 之前只读 VerifyNewRef 的一切失败（含取消与超时）
// 统一归类为 SideEffectFailedNotApplied，确保状态机立即执行有界非取消补偿删除新写凭据。
func ClassifyVerifyHookError(_ error) fsm.SideEffectOutcome { return fsm.SideEffectFailedNotApplied }

// ClassifyCommitCASError 按 fail-closed 原则分类配置 CAS 提交错误。
func ClassifyCommitCASError(err error) fsm.DurabilityStatus {
	switch {
	case errors.Is(err, ports.ErrRevisionConflict), errors.Is(err, ports.ErrInvalidArgument), errors.Is(err, ports.ErrInvalidRevision),
		errors.Is(err, ports.ErrPermissionDenied), errors.Is(err, ports.ErrLimitExceeded), errors.Is(err, ports.ErrNotFound), errors.Is(err, ports.ErrAlreadyExists):
		return fsm.DurabilityNotApplied
	default:
		return fsm.DurabilityOutcomeUnknown
	}
}

// ClassifyVaultDeleteError 按 fail-closed 原则分类 Vault.Delete 失败结果。
func ClassifyVaultDeleteError(err error) fsm.SideEffectOutcome {
	if errors.Is(err, ports.ErrVaultLocked) || errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrPermissionDenied) {
		return fsm.SideEffectFailedNotApplied
	}
	return fsm.SideEffectOutcomeUnknown
}
