package legacyschema

import (
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

func decodeGuardrailSection(node *yaml.Node, unknowns *[]UnknownField) (*LegacyGuardrailConfig, error) {
	if isNullNode(node) {
		return nil, nil
	}
	var out LegacyGuardrailConfig
	err := iterMapping(node, "guardrail", ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return applyGuardrailField(&out, key, val, line, unknowns)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func applyGuardrailField(out *LegacyGuardrailConfig, key string, val *yaml.Node, line int, unknowns *[]UnknownField) error {
	switch key {
	case "disabled":
		return decodeBoolField(val, "guardrail", "disabled", ErrInvalidLegacyConfig, &out.Disabled)
	case "audit_log":
		return decodeStringField(val, "guardrail", "audit_log", ErrInvalidLegacyConfig, &out.AuditLog)
	case "approval_threshold":
		return decodeStringField(val, "guardrail", "approval_threshold", ErrInvalidLegacyConfig, &out.ApprovalThreshold)
	case "blocked_patterns":
		return decodeStringSliceField(val, "guardrail", "blocked_patterns", ErrInvalidLegacyConfig, &out.BlockedPatterns)
	case "protected_paths":
		return decodeStringSliceField(val, "guardrail", "protected_paths", ErrInvalidLegacyConfig, &out.ProtectedPaths)
	case "nodes":
		overrides, err := decodeGuardrailNodes(val, unknowns)
		if err != nil {
			return err
		}
		out.NodeOverrides = overrides
		return nil
	case "no_elicit_fallback":
		return decodeStringField(val, "guardrail", "no_elicit_fallback", ErrInvalidLegacyConfig, &out.NoElicitFallback)
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "guardrail", Field: key, Line: line})
		return nil
	}
}

func decodeGuardrailNodes(val *yaml.Node, unknowns *[]UnknownField) (map[string]LegacyGuardrailNodeConfig, error) {
	if isNullNode(val) {
		return nil, nil
	}
	out := make(map[string]LegacyGuardrailNodeConfig)
	err := iterMapping(val, "guardrail.nodes", ErrInvalidLegacyConfig, func(pattern string, nNode *yaml.Node, _ int) error {
		if isNullNode(nNode) {
			out[pattern] = LegacyGuardrailNodeConfig{}
			return nil
		}
		section := "guardrail.nodes." + pattern
		var item LegacyGuardrailNodeConfig
		if err := iterMapping(nNode, section, ErrInvalidLegacyConfig, func(key string, v *yaml.Node, line int) error {
			if key == "approval_threshold" {
				s, sErr := decodeStringScalar(v, section, "approval_threshold", ErrInvalidLegacyConfig)
				if sErr != nil {
					return sErr
				}
				item.ApprovalThreshold = s
				return nil
			}
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
			return nil
		}); err != nil {
			return err
		}
		out[pattern] = item
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func decodeMCPSection(node *yaml.Node, unknowns *[]UnknownField) (*LegacyMCPConfig, error) {
	if isNullNode(node) {
		return nil, nil
	}
	var out LegacyMCPConfig
	err := iterMapping(node, "mcp", ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		if key == "token" || key == "bearer_token" {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaPlaintextForbidden,
				i18n.BoundStr("field", key), i18n.Str("section", "mcp"))
		}
		return applyMCPField(&out, key, val, line, unknowns)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func applyMCPField(out *LegacyMCPConfig, key string, val *yaml.Node, line int, unknowns *[]UnknownField) error {
	if dst := mcpStringFieldPtr(out, key); dst != nil {
		s, err := decodeStringScalar(val, "mcp", key, ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		*dst = s
		return nil
	}
	if dst := mcpIntFieldPtr(out, key); dst != nil {
		if isNullNode(val) {
			return nil
		}
		v, err := decodeIntScalar(val, "mcp", key, ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		*dst = &v
		return nil
	}
	return applyMCPSpecialField(out, key, val, line, unknowns)
}

func applyMCPSpecialField(out *LegacyMCPConfig, key string, val *yaml.Node, line int, unknowns *[]UnknownField) error {
	switch key {
	case "allowed_hosts":
		list, err := decodeStringSlice(val, "mcp", "allowed_hosts", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		out.AllowedHosts = list
	case "allowed_origins":
		list, err := decodeStringSlice(val, "mcp", "allowed_origins", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		out.AllowedOrigins = list
	case "max_file_bytes":
		if isNullNode(val) {
			return nil
		}
		v, err := decodeInt64Scalar(val, "mcp", "max_file_bytes", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		out.MaxFileBytes = &v
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "mcp", Field: key, Line: line})
	}
	return nil
}

func mcpStringFieldPtr(out *LegacyMCPConfig, key string) *string {
	switch key {
	case "transport":
		return &out.Transport
	case "listen":
		return &out.Listen
	case "public_url":
		return &out.PublicURL
	case "token_file":
		return &out.TokenFile
	case "token_env":
		return &out.TokenEnv
	case "state_dir":
		return &out.StateDir
	case "header_timeout":
		return &out.HeaderTimeout
	case "body_timeout":
		return &out.BodyTimeout
	case "stream_idle_timeout":
		return &out.StreamIdleTimeout
	case "tool_timeout":
		return &out.ToolTimeout
	case "session_timeout":
		return &out.SessionTimeout
	case "shutdown_timeout":
		return &out.ShutdownTimeout
	case "transfer_start_window":
		return &out.TransferStartWindow
	case "transfer_retention":
		return &out.TransferRetention
	case "transfer_timeout":
		return &out.TransferTimeout
	case "commit_timeout":
		return &out.CommitTimeout
	default:
		return nil
	}
}

func mcpIntFieldPtr(out *LegacyMCPConfig, key string) **int {
	switch key {
	case "max_sessions":
		return &out.MaxSessions
	case "max_requests":
		return &out.MaxRequests
	case "max_active_transfers":
		return &out.MaxActiveTransfers
	case "max_transfers_per_target":
		return &out.MaxTransfersPerTarget
	case "max_ready_transfers":
		return &out.MaxReadyTransfers
	case "max_transfer_records":
		return &out.MaxTransferRecords
	default:
		return nil
	}
}
