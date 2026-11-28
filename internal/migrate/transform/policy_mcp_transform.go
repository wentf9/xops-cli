package transform

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

func transformGuardrail(
	legacy *legacyschema.LegacyGuardrailConfig,
	opts ConfigTransformOptions,
	remapper *remapState,
	rep *reportBuilder,
) *yamlcodec.PolicyConfigDTO {
	if legacy == nil {
		return nil
	}
	tightenSev := consentSeverity(opts.AllowLossy || opts.AcceptGuardrailTighten)
	if legacy.Disabled {
		rep.add(tightenSev, IncompatGuardrailDisabled, "guardrail.disabled", i18n.NewMessage(
			i18n.KeyMigrateTransformGuardrailDisabled,
		))
	}

	gDTO := &yamlcodec.GuardrailConfigDTO{
		ApprovalThreshold: normalizeRiskThreshold("guardrail.approval_threshold", legacy.ApprovalThreshold, rep),
		NoElicitFallback:  mapGuardrailFallback(legacy.NoElicitFallback, tightenSev, rep),
		AuditLog:          legacy.AuditLog,
		ProtectedPaths:    slices.Clone(legacy.ProtectedPaths),
		BlockedPatterns:   filterBlockedPatterns(legacy.BlockedPatterns, rep),
		NodeOverrides:     mapGuardrailNodeOverrides(legacy.NodeOverrides, remapper, rep),
	}
	return &yamlcodec.PolicyConfigDTO{Guardrail: gDTO}
}

func mapGuardrailFallback(raw string, tightenSev Severity, rep *reportBuilder) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", "deny", "challenge":
		return norm
	default:
		rep.add(tightenSev, IncompatGuardrailFallback, "guardrail.no_elicit_fallback", i18n.NewMessage(
			i18n.KeyMigrateTransformGuardrailFallback,
			i18n.BoundStr("value", raw),
		))
		return "challenge"
	}
}

func normalizeRiskThreshold(path, raw string, rep *reportBuilder) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", "safe", "moderate", "dangerous":
		return norm
	case "critical":
		rep.add(SeverityWarning, IncompatIgnoredField, path, i18n.NewMessage(
			domi18n.KeyCommonFieldInvalid,
			i18n.Str("field", "approval_threshold"),
			i18n.BoundStr("value", raw),
		))
		return "dangerous"
	default:
		rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", raw),
			i18n.Str("field", "approval_threshold"),
			i18n.BoundStr("section", path),
		))
		return ""
	}
}

func filterBlockedPatterns(patterns []string, rep *reportBuilder) []string {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]string, 0, len(patterns))
	for _, pat := range patterns {
		if err := security.ValidateGlob(pat); err != nil {
			rep.add(SeverityBlocking, IncompatInvalidReference, "guardrail.blocked_patterns", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", pat),
				i18n.Str("field", "blocked_patterns"),
				i18n.Str("section", "guardrail"),
			))
			continue
		}
		out = append(out, pat)
	}
	return out
}

func mapGuardrailNodeOverrides(
	raw map[string]legacyschema.LegacyGuardrailNodeConfig,
	remapper *remapState,
	rep *reportBuilder,
) map[string]yamlcodec.NodeOverrideDTO {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]yamlcodec.NodeOverrideDTO, len(raw))
	for _, pat := range slices.Sorted(maps.Keys(raw)) {
		mappedPat := pat
		if !strings.ContainsAny(pat, "*?[") {
			if newNode, ok := remapper.nodeMap[pat]; ok {
				mappedPat = newNode
			}
		}
		if th := normalizeRiskThreshold("guardrail.nodes."+pat+".approval_threshold", raw[pat].ApprovalThreshold, rep); th != "" {
			out[mappedPat] = yamlcodec.NodeOverrideDTO{ApprovalThreshold: th}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// buildLaunchProfile 委托 xformutil.BuildLaunchProfile 并将其告警/阻断投影至 MigrationReport。
func buildLaunchProfile(
	section string,
	legacy *legacyschema.LegacyExecutionConfig,
	rep *reportBuilder,
) algebraic.Option[execution.LaunchProfile] {
	lpOpt, warns := xformutil.BuildLaunchProfile(legacy)
	for _, w := range warns {
		path := section
		if w.Field != "" && w.Field != "execution" {
			path = section + "." + w.Field
		}
		if w.IsBlock {
			if w.Value != "" {
				rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
					i18n.KeyMigrateSchemaInvalidFieldValue,
					i18n.BoundStr("value", w.Value),
					i18n.BoundStr("field", w.Field),
					i18n.BoundStr("section", section),
				))
			} else {
				rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
					i18n.KeyMigrateSchemaInvalidField,
					i18n.Str("field", "execution"),
					i18n.BoundStr("section", section),
				))
			}
			continue
		}
		rep.add(SeverityWarning, IncompatIgnoredField, path, i18n.NewMessage(
			domi18n.KeyCommonMutuallyExclusive,
			i18n.BoundStr("first", w.First),
			i18n.BoundStr("second", w.Second),
		))
	}
	return lpOpt
}

func transformMCP(legacy *legacyschema.LegacyMCPConfig, rep *reportBuilder) *yamlcodec.MCPConfigDTO {
	if legacy == nil {
		return nil
	}
	for _, name := range xformutil.IgnoredMCPFields(legacy) {
		rep.add(SeverityWarning, IncompatIgnoredField, "mcp."+name, i18n.NewMessage(
			i18n.KeyMigrateTransformIgnoredMCPField,
			i18n.BoundStr("field", name),
		))
	}
	dto := &yamlcodec.MCPConfigDTO{
		Transport:       legacy.Transport,
		Listen:          legacy.Listen,
		PublicURL:       legacy.PublicURL,
		TransferRoot:    legacy.StateDir,
		AllowedHosts:    slices.Clone(legacy.AllowedHosts),
		AllowedOrigins:  slices.Clone(legacy.AllowedOrigins),
		HeaderTimeout:   parsePositiveMCPDuration("mcp.header_timeout", legacy.HeaderTimeout, rep),
		ShutdownTimeout: parsePositiveMCPDuration("mcp.shutdown_timeout", legacy.ShutdownTimeout, rep),
		Auth:            buildMCPAuth(legacy.TokenFile, legacy.TokenEnv, rep),
	}
	if legacy.MaxSessions != nil && *legacy.MaxSessions > 0 {
		v := *legacy.MaxSessions
		dto.MaxSessions = &v
	}
	if xformutil.IsEmptyMCPDTO(dto) {
		return nil
	}
	return dto
}

func buildMCPAuth(tokenFile, tokenEnv string, rep *reportBuilder) *yamlcodec.MCPAuthDTO {
	hasFile := strings.TrimSpace(tokenFile) != ""
	hasEnv := strings.TrimSpace(tokenEnv) != ""
	switch {
	case hasFile && hasEnv:
		// v2 mcp.auth 强制 token_ref/token_file/token_env 三选一互斥；优先保留句柄校验的 token_file。
		rep.add(SeverityWarning, IncompatIgnoredField, "mcp.token_env", i18n.NewMessage(
			i18n.KeyMigrateTransformIgnoredMCPField,
			i18n.Str("field", "token_env"),
		))
		return &yamlcodec.MCPAuthDTO{TokenFile: tokenFile}
	case hasFile:
		return &yamlcodec.MCPAuthDTO{TokenFile: tokenFile}
	case hasEnv:
		return &yamlcodec.MCPAuthDTO{TokenEnv: tokenEnv}
	default:
		return nil
	}
}

func parsePositiveMCPDuration(path, raw string, rep *reportBuilder) *algebraic.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	d, err := algebraic.ParseDuration(trimmed)
	if err != nil || !d.IsPositive() {
		rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidDuration,
			i18n.BoundStr("value", raw),
			i18n.BoundStr("field", path),
			i18n.Str("section", "mcp"),
		))
		return nil
	}
	return &d
}

func recordUnknownFields(unknowns []legacyschema.UnknownField, rep *reportBuilder) {
	for _, u := range unknowns {
		path := u.Section + "." + u.Field
		if u.Section == "" {
			path = u.Field
		}
		rep.add(SeverityWarning, IncompatIgnoredField, path, i18n.NewMessage(
			i18n.KeyMigrateTransformIgnoredUnknownField,
			i18n.BoundStr("field", u.Field),
			i18n.BoundStr("section", u.Section),
		))
	}
}
