package credutil

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// Vault 6 项维护用例请求、交互请求与结果 DTO 定义（供 credential 类型别名零破坏重导出，绝不含明文或 SecretBox）。
type (
	// VaultInspectRequest 描述只读离线凭据库元数据与完整性巡检请求（CapInspect / RiskSafe）。
	VaultInspectRequest struct {
		Store           string
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// VaultRewrapCallRequest 描述重写离线凭据库包装密钥请求（改密、passphrase <-> key_file 互切或 KDF 升级）。
	VaultRewrapCallRequest struct {
		Store           string
		Request         ports.VaultRewrapRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// VaultRewrapCallResult 封装 Rewrap 完成后的不可变维护报告与持久化解锁配置同步状态。
	VaultRewrapCallResult struct {
		Report       ports.VaultRewrapReport `json:"report"`
		Store        string                  `json:"store,omitzero"`
		ConfigSynced bool                    `json:"config_synced"`
	}
	// VaultReencryptCallRequest 描述全量轮换 DEK 重加密离线凭据库请求。
	VaultReencryptCallRequest struct {
		Store           string
		Request         ports.VaultReencryptRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// VaultCloneCallRequest 描述一致性快照克隆离线凭据库请求。
	VaultCloneCallRequest struct {
		Store           string
		Request         ports.VaultCloneRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// VaultRestoreCallRequest 描述从校验备份源目录恢复离线凭据库请求。
	VaultRestoreCallRequest struct {
		Store           string
		Request         ports.VaultRestoreRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// VaultPruneCallRequest 描述清理离线凭据库孤儿暂存与中断重加密残余目录请求。
	VaultPruneCallRequest struct {
		Store           string
		Request         ports.VaultPruneRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// InteractiveVaultRewrapRequest 描述交互式采集旧/新主口令并重写离线凭据库包装密钥的请求。
	InteractiveVaultRewrapRequest struct {
		Store            string
		Request          ports.VaultRewrapRequest
		CurrentPrompt    algebraic.Option[ports.SecretPromptRequest]
		NewPrompt        algebraic.Option[ports.SecretPromptRequest]
		ConfirmNewPrompt algebraic.Option[ports.SecretPromptRequest]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approval         algebraic.Option[gate.ApprovalSubmission]
		OperationStream  *events.OperationStream
	}
	// InteractiveVaultReencryptRequest 描述交互式采集主口令并轮换 DEK 重加密离线凭据库的请求。
	InteractiveVaultReencryptRequest struct {
		Store           string
		Request         ports.VaultReencryptRequest
		Prompt          algebraic.Option[ports.SecretPromptRequest]
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
)

// ValidateInteractiveRewrapPrompts 校验交互式 Rewrap 请求的包装规格与各可选提示规格合法性。
func ValidateInteractiveRewrapPrompts(req InteractiveVaultRewrapRequest) error {
	if !req.Request.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "VaultRewrapRequest"))
	}
	if p, ok := req.CurrentPrompt.Get(); ok && !p.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CurrentPrompt"))
	}
	if p, ok := req.NewPrompt.Get(); ok && !p.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NewPrompt"))
	}
	if p, ok := req.ConfirmNewPrompt.Get(); ok && !p.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ConfirmNewPrompt"))
	}
	return nil
}

// StoreGateParams 按动作名与可选存储名构造门控参数映射与默认摘要。
func StoreGateParams(action, resolvedStore string) (map[string]string, string) {
	params := make(map[string]string, 4)
	if resolvedStore != "" {
		params["store"] = resolvedStore
		return params, action + " " + resolvedStore
	}
	return params, action
}

// WithOptionalSecretBytes 将非 nil 字节切片经 secret.WithBytes 包装并清零，nil 切片直接传递 nil *secret.SecretBox（供 key_file 模式使用）。
//
//xops:syncclosure
//xops:borrowed
func WithOptionalSecretBytes(raw []byte, fn func(box *secret.SecretBox) error) error {
	if raw == nil {
		return fn(nil)
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

// ValidateOptionalSecretBox 校验可选借用 *secret.SecretBox（nil 允许，非 nil 必须有效）。
func ValidateOptionalSecretBox(
	//xops:borrowed
	box *secret.SecretBox,
	invalidErr error,
) error {
	if box != nil && !box.IsValid() {
		return invalidErr
	}
	return nil
}
