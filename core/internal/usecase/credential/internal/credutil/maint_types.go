package credutil

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	VaultInspectRequest struct {
		Store           string
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	VaultRewrapCallRequest struct {
		Store           string
		Request         ports.VaultRewrapRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	VaultRewrapCallResult struct {
		Report       ports.VaultRewrapReport `json:"report"`
		Store        string                  `json:"store,omitzero"`
		ConfigSynced bool                    `json:"config_synced"`
	}
	VaultReencryptCallRequest struct {
		Store           string
		Request         ports.VaultReencryptRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	VaultCloneCallRequest struct {
		Store           string
		Request         ports.VaultCloneRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	VaultRestoreCallRequest struct {
		Store           string
		Request         ports.VaultRestoreRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	VaultPruneCallRequest struct {
		Store           string
		Request         ports.VaultPruneRequest
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	InteractiveVaultRewrapRequest struct {
		Store            string
		Request          ports.VaultRewrapRequest
		CurrentPrompt    algebraic.Option[ports.SecretPromptRequest]
		NewPrompt        algebraic.Option[ports.SecretPromptRequest]
		ConfirmNewPrompt algebraic.Option[ports.SecretPromptRequest]
		ScopeSummary     string
		Risk             algebraic.Option[security.RiskLevel]
		Approver         ports.ApprovalPort
		OperationStream  *events.OperationStream
	}
	InteractiveVaultReencryptRequest struct {
		Store           string
		Request         ports.VaultReencryptRequest
		Prompt          algebraic.Option[ports.SecretPromptRequest]
		ScopeSummary    string
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
)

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

func StoreGateParams(action, resolvedStore string) (map[string]string, string) {
	params := make(map[string]string, 4)
	if resolvedStore != "" {
		params["store"] = resolvedStore
		return params, action + " " + resolvedStore
	}
	return params, action
}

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
