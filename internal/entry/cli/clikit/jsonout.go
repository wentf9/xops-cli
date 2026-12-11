package clikit

import (
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ReferenceConflictView struct {
	AssetKind        string                      `json:"asset_kind"`
	Subject          string                      `json:"subject"`
	AssetReferences  []inventory.AssetReference  `json:"asset_references,omitzero"`
	SecretReferences []inventory.SecretReference `json:"secret_references,omitzero"`
}

type ErrorEnvelope struct {
	OK          bool                   `json:"ok"`
	ExitCode    int                    `json:"exit_code"`
	ErrorCode   string                 `json:"error_code"`
	Error       string                 `json:"error"`
	OperationID security.OperationID   `json:"operation_id,omitzero"`
	TraceID     security.TraceID       `json:"trace_id,omitzero"`
	Conflict    *ReferenceConflictView `json:"reference_conflict,omitzero"`
	Approval    *ApprovalContextView   `json:"approval_context,omitzero"`
}

func WriteJSON(w io.Writer, v any) error {
	return buildinfo.WriteCanonicalJSON(w, v)
}

func WriteJSONError(w io.Writer, exitCode int, err error) {
	WriteJSONErrorWithTraceLocalized(w, nil, exitCode, OperationTrace{}, err)
}

func WriteJSONErrorWithTraceLocalized(w io.Writer, loc *i18n.Localizer, exitCode int, trace OperationTrace, err error) {
	effLoc := EnsureLocalizer(loc)
	msg := effLoc.T(i18n.KeyCLICommandFailed)
	if err != nil {
		msg = effLoc.RenderError(err)
	}
	env := ErrorEnvelope{
		OK:        false,
		ExitCode:  exitCode,
		ErrorCode: ClassifyErrorCode(err),
		Error:     msg,
	}
	if trace.IsValid() {
		env.OperationID = trace.OperationID
		env.TraceID = trace.TraceID
	}
	if rc, ok := engine.ExtractReferenceConflict(err); ok && rc.IsValid() {
		env.Conflict = &ReferenceConflictView{
			AssetKind:        rc.AssetKind(),
			Subject:          rc.Subject(),
			AssetReferences:  rc.AssetReferences(),
			SecretReferences: rc.SecretReferences(),
		}
	}
	env.Approval = extractApprovalContextView(err)
	if mErr := WriteJSON(w, env); mErr != nil {
		_, _ = fmt.Fprintf(w, "{\"error\":%q,\"error_code\":\"json_marshal_error\",\"exit_code\":%d,\"ok\":false}\n", msg, exitCode)
	}
}

type errCodeRule struct {
	target error
	code   string
}

func cliErrorCodeRules() []errCodeRule {
	return []errCodeRule{
		{ErrUsage, "usage_error"},
		{ErrInvalidConfig, "invalid_config"},
		{ErrAppNotInitialized, "app_not_initialized"},
		{ErrNotConfigured, "not_configured"},
		{ErrUnsupportedRunner, "unsupported_runner"},
	}
}

func ClassifyErrorCode(err error) string {
	if err == nil {
		return "ok"
	}
	for _, rule := range cliErrorCodeRules() {
		if errors.Is(err, rule.target) {
			return rule.code
		}
	}
	return engine.ClassifyErrorCode(err)
}
