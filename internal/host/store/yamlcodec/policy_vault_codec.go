package yamlcodec

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

type (
	//xops:dto
	VaultConfigDTO struct {
		DefaultStore     string                   `yaml:"default_store,omitempty"`
		RememberPrompted string                   `yaml:"remember_prompted,omitempty"`
		Stores           map[string]VaultStoreDTO `yaml:"stores,omitempty"`
	}
	//xops:dto
	VaultStoreDTO struct {
		Kind           string              `yaml:"kind"`
		Path           string              `yaml:"path,omitempty"`
		Unlock         string              `yaml:"unlock,omitempty"`
		KeyFile        string              `yaml:"key_file,omitempty"`
		Command        string              `yaml:"command,omitempty"`
		Args           []string            `yaml:"args,omitempty"`
		Timeout        *algebraic.Duration `yaml:"timeout,omitempty"`
		ReadOnly       bool                `yaml:"read_only,omitempty"`
		NonInteractive bool                `yaml:"non_interactive,omitempty"`
		UnlockIdleTTL  *algebraic.Duration `yaml:"unlock_idle_ttl,omitempty"`
		PromptTimeout  *algebraic.Duration `yaml:"prompt_timeout,omitempty"`
		UnlockTimeout  *algebraic.Duration `yaml:"unlock_timeout,omitempty"`
	}
	//xops:dto
	PolicyConfigDTO struct {
		CLIDefault string              `yaml:"cli_default,omitempty"`
		MCPDefault string              `yaml:"mcp_default,omitempty"`
		Guardrail  *GuardrailConfigDTO `yaml:"guardrail,omitempty"`
	}
	//xops:dto
	NodeOverrideDTO struct {
		ApprovalThreshold string `yaml:"approval_threshold,omitempty"`
		DecisionFloor     string `yaml:"decision_floor,omitempty"`
	}
	//xops:dto
	GuardrailConfigDTO struct {
		ApprovalThreshold string                     `yaml:"approval_threshold,omitempty"`
		AuditLog          string                     `yaml:"audit_log,omitempty"`
		AuditCommandMode  string                     `yaml:"audit_command_mode,omitempty"`
		ProtectedPaths    []string                   `yaml:"protected_paths,omitempty"`
		BlockedPatterns   []string                   `yaml:"blocked_patterns,omitempty"`
		NodeOverrides     map[string]NodeOverrideDTO `yaml:"node_overrides,omitempty"`
		ApprovalTTL       *algebraic.Duration        `yaml:"approval_ttl,omitempty"`
	}
)

var _ yaml.Marshaler = GuardrailConfigDTO{}

// MarshalYAML 绕过 yaml/v3 omitempty 丢弃空切片的限制，在 ProtectedPaths 为非 nil 空切片时保留 `protected_paths: []` 以区分“显式清空默认受保护路径”与“省略使用默认”。
func (g GuardrailConfigDTO) MarshalYAML() (any, error) {
	if g.ProtectedPaths == nil || len(g.ProtectedPaths) > 0 {
		type guardrailPlain GuardrailConfigDTO
		return guardrailPlain(g), nil
	}
	type guardrailExplicitEmpty struct {
		ApprovalThreshold string                     `yaml:"approval_threshold,omitempty"`
		AuditLog          string                     `yaml:"audit_log,omitempty"`
		AuditCommandMode  string                     `yaml:"audit_command_mode,omitempty"`
		ProtectedPaths    []string                   `yaml:"protected_paths"`
		BlockedPatterns   []string                   `yaml:"blocked_patterns,omitempty"`
		NodeOverrides     map[string]NodeOverrideDTO `yaml:"node_overrides,omitempty"`
		ApprovalTTL       *algebraic.Duration        `yaml:"approval_ttl,omitempty"`
	}
	return guardrailExplicitEmpty{
		ApprovalThreshold: g.ApprovalThreshold,
		AuditLog:          g.AuditLog,
		AuditCommandMode:  g.AuditCommandMode,
		ProtectedPaths:    []string{},
		BlockedPatterns:   g.BlockedPatterns,
		NodeOverrides:     g.NodeOverrides,
		ApprovalTTL:       g.ApprovalTTL,
	}, nil
}

func (d *NodeOverrideDTO) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || value.Tag == "!!null" {
		return i18n.E(i18n.KeyHostYAMLNodeOverrideInvalid)
	}
	if value.Kind == yaml.ScalarNode {
		*d = NodeOverrideDTO{ApprovalThreshold: value.Value}
		return nil
	}
	if value.Kind != yaml.MappingNode || len(value.Content)%2 != 0 {
		return i18n.E(i18n.KeyHostYAMLNodeOverrideInvalid)
	}
	return decodeNodeOverrideMapping(d, value.Content)
}

func decodeNodeOverrideMapping(dst *NodeOverrideDTO, content []*yaml.Node) error {
	var parsed NodeOverrideDTO
	seenThreshold, seenFloor := false, false
	for i := 0; i < len(content); i += 2 {
		kNode, vNode := content[i], content[i+1]
		if vNode.Kind != yaml.ScalarNode || vNode.Tag == "!!null" {
			return i18n.E(i18n.KeyHostYAMLNodeOverrideInvalid)
		}
		switch kNode.Value {
		case "approval_threshold":
			if seenThreshold {
				return i18n.E(i18n.KeyHostYAMLDuplicateField, i18n.Str("section", "policy.guardrail.node_overrides"), i18n.Str("field", "approval_threshold"))
			}
			parsed.ApprovalThreshold, seenThreshold = vNode.Value, true
		case "decision_floor":
			if seenFloor {
				return i18n.E(i18n.KeyHostYAMLDuplicateField, i18n.Str("section", "policy.guardrail.node_overrides"), i18n.Str("field", "decision_floor"))
			}
			parsed.DecisionFloor, seenFloor = vNode.Value, true
		default:
			return i18n.E(i18n.KeyHostYAMLUnknownField, i18n.Str("section", "policy.guardrail.node_overrides"), i18n.BoundStr("field", kNode.Value))
		}
	}
	*dst = parsed
	return nil
}

func DecodeNodeOverridesDTO(entries map[string]NodeOverrideDTO) (security.NodeOverrides, error) {
	var zero security.NodeOverrides
	if len(entries) == 0 {
		return security.EmptyNodeOverrides(), nil
	}
	rules := make([]security.NodeOverrideRule, 0, len(entries))
	for _, pat := range slices.Sorted(maps.Keys(entries)) {
		rule, err := decodeSingleNodeOverride(pat, entries[pat])
		if err != nil {
			return zero, err
		}
		rules = append(rules, rule)
	}
	return security.NewNodeOverrides(rules...)
}

func decodeSingleNodeOverride(pattern string, dto NodeOverrideDTO) (security.NodeOverrideRule, error) {
	var zero security.NodeOverrideRule
	th, err := security.ParseRiskLevel(dto.ApprovalThreshold)
	if err != nil {
		return zero, i18n.Wrap(err, i18n.KeyHostYAMLNodeOverrideFieldInvalid, i18n.BoundStr("pattern", pattern), i18n.Str("field", "approval_threshold"))
	}
	if strings.TrimSpace(dto.DecisionFloor) == "" {
		return security.NewNodeOverrideRule(pattern, th)
	}
	fl, err := security.ParseDecisionKind(dto.DecisionFloor)
	if err != nil {
		return zero, i18n.Wrap(err, i18n.KeyHostYAMLNodeOverrideFieldInvalid, i18n.BoundStr("pattern", pattern), i18n.Str("field", "decision_floor"))
	}
	return security.NewNodeOverrideRuleWithFloor(pattern, th, fl)
}

func EncodeNodeOverridesDTO(ov security.NodeOverrides) (map[string]NodeOverrideDTO, error) {
	if !ov.IsValid() {
		return nil, security.ErrInvalidNodeOverride
	}
	rules := ov.Rules()
	if len(rules) == 0 {
		return nil, nil
	}
	out := make(map[string]NodeOverrideDTO, len(rules))
	for _, r := range rules {
		dto := NodeOverrideDTO{ApprovalThreshold: r.ApprovalThreshold().String()}
		if r.DecisionFloor() != security.DecisionKindAllow {
			dto.DecisionFloor = r.DecisionFloor().String()
		}
		out[r.Pattern()] = dto
	}
	return out, nil
}

func validateVaultConfigDTO(v *VaultConfigDTO) error {
	if v == nil {
		return nil
	}
	if !isEmptyOrIn(v.RememberPrompted, "always", "ask", "never") || hasForbiddenControl(v.RememberPrompted) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "vault.remember_prompted"), i18n.BoundStr("value", v.RememberPrompted))
	}
	for _, name := range slices.Sorted(maps.Keys(v.Stores)) {
		if err := validateVaultStoreDTO(name, v.Stores[name]); err != nil {
			return err
		}
	}
	if v.DefaultStore != "" {
		if len(v.Stores) > 0 {
			if _, ok := v.Stores[v.DefaultStore]; !ok {
				return i18n.E(i18n.KeyHostYAMLVaultDefaultUndeclared, i18n.BoundStr("store", v.DefaultStore))
			}
		} else if secret.ValidateStoreName(v.DefaultStore) != nil {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "vault.default_store"), i18n.BoundStr("value", v.DefaultStore))
		}
	}
	return nil
}

func validateVaultStoreDTO(name string, st VaultStoreDTO) error {
	if secret.ValidateStoreName(name) != nil || hasForbiddenControl(st.Kind) {
		return i18n.E(i18n.KeyHostYAMLVaultStoreInvalid, i18n.BoundStr("name", name), i18n.BoundStr("kind", st.Kind))
	}
	switch strings.ToLower(strings.TrimSpace(st.Kind)) {
	case "offline_aead":
		return validateOfflineAEADVaultStore(name, st)
	case "os_keychain":
		return validateOSKeychainVaultStore(st)
	case "external_helper":
		return validateExternalHelperVaultStore(name, st)
	case "none":
		return validateNoneVaultStore(st)
	default:
		return i18n.E(i18n.KeyHostYAMLVaultStoreInvalid, i18n.BoundStr("name", name), i18n.BoundStr("kind", st.Kind))
	}
}

func hasVaultOfflineFields(st VaultStoreDTO) bool {
	return st.Path != "" || st.Unlock != "" || st.KeyFile != "" ||
		st.NonInteractive || st.UnlockIdleTTL != nil || st.PromptTimeout != nil || st.UnlockTimeout != nil
}

func hasVaultHelperFields(st VaultStoreDTO) bool {
	return st.Command != "" || st.Args != nil || st.Timeout != nil
}

func validateOfflineAEADVaultStore(name string, st VaultStoreDTO) error {
	if hasVaultHelperFields(st) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "offline_aead"))
	}
	if isBlankOrControl(st.Path) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".path"), i18n.BoundStr("value", st.Path))
	}
	if err := validateOfflineVaultDurations(name, st); err != nil {
		return err
	}
	return validateOfflineVaultUnlock(name, st)
}

func validateOfflineVaultDurations(name string, st VaultStoreDTO) error {
	prefix := "vault.stores." + name + "."
	for _, item := range [3]struct {
		suffix string
		dur    *algebraic.Duration
	}{
		{"unlock_idle_ttl", st.UnlockIdleTTL},
		{"prompt_timeout", st.PromptTimeout},
		{"unlock_timeout", st.UnlockTimeout},
	} {
		if err := validatePositiveDurationPtr(prefix+item.suffix, item.dur); err != nil {
			return err
		}
	}
	return nil
}

func validateOfflineVaultUnlock(name string, st VaultStoreDTO) error {
	if isBlankOrControl(st.KeyFile) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".key_file"), i18n.BoundStr("value", st.KeyFile))
	}
	if isBlankOrControl(st.Unlock) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".unlock"), i18n.BoundStr("value", st.Unlock))
	}
	hasKeyFile := st.KeyFile != ""
	switch strings.ToLower(strings.TrimSpace(st.Unlock)) {
	case "", "passphrase":
		if hasKeyFile {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "vault.unlock.passphrase"))
		}
		return nil
	case "key_file":
		if !hasKeyFile {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "vault.unlock.key_file"))
		}
		return nil
	default:
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".unlock"), i18n.BoundStr("value", st.Unlock))
	}
}

func validateOSKeychainVaultStore(st VaultStoreDTO) error {
	if hasVaultOfflineFields(st) || hasVaultHelperFields(st) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "os_keychain"))
	}
	return nil
}

func validateExternalHelperVaultStore(name string, st VaultStoreDTO) error {
	if hasVaultOfflineFields(st) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "external_helper"))
	}
	if strings.TrimSpace(st.Command) == "" || hasForbiddenControl(st.Command) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".command"), i18n.BoundStr("value", st.Command))
	}
	for _, arg := range st.Args {
		if hasForbiddenControl(arg) {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.BoundStr("field", "vault.stores."+name+".args"), i18n.BoundStr("value", arg))
		}
	}
	return validatePositiveDurationPtr("vault.stores."+name+".timeout", st.Timeout)
}

func validateNoneVaultStore(st VaultStoreDTO) error {
	if st.ReadOnly || hasVaultOfflineFields(st) || hasVaultHelperFields(st) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "none"))
	}
	return nil
}

func validatePolicyConfigDTO(p *PolicyConfigDTO) error {
	if p == nil {
		return nil
	}
	if !isEmptyOrIn(p.CLIDefault, "direct_operator", "strict", "strict_operator", "strict_agent") ||
		!isEmptyOrIn(p.MCPDefault, "direct_operator", "strict", "strict_operator", "strict_agent") {
		return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "policy"))
	}
	if g := p.Guardrail; g != nil {
		return validateGuardrailConfigDTO(g)
	}
	return nil
}

func validateGuardrailConfigDTO(g *GuardrailConfigDTO) error {
	if err := validateOptionalRiskLevel(g.ApprovalThreshold); err != nil {
		return err
	}
	if g.AuditCommandMode != "" {
		if hasForbiddenControl(g.AuditCommandMode) {
			return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.audit_command_mode"))
		}
		if _, err := security.ParseAuditCommandMode(g.AuditCommandMode); err != nil {
			return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.audit_command_mode"))
		}
	}
	if err := validatePositiveDurationPtr("policy.guardrail.approval_ttl", g.ApprovalTTL); err != nil {
		return err
	}
	for _, pat := range g.ProtectedPaths {
		if err := security.ValidateGlob(pat); err != nil {
			return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.protected_paths"))
		}
	}
	if len(g.BlockedPatterns) > 0 {
		if _, err := security.NewBlockedCommandMatcher(g.BlockedPatterns); err != nil {
			return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.blocked_patterns"))
		}
	}
	if _, err := DecodeNodeOverridesDTO(g.NodeOverrides); err != nil {
		return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.node_overrides"))
	}
	return nil
}

func validateOptionalRiskLevel(raw string) error {
	if raw == "" {
		return nil
	}
	if _, err := security.ParseRiskLevel(raw); err != nil {
		return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail"))
	}
	return nil
}
