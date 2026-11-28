package yamlcodec

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// VaultConfigDTO、VaultStoreDTO、PolicyConfigDTO、NodeOverrideDTO 与 GuardrailConfigDTO
// 定义 XOps v2 YAML vNext 凭据库配置段与安全策略/护栏配置段的强判别式 DTO，
// 所有持久化时长字段强制使用 algebraic.Duration（零裸 time.Duration）。
type (
	//xops:dto
	VaultConfigDTO struct {
		DefaultStore     string                   `yaml:"default_store,omitempty"`
		RememberPrompted string                   `yaml:"remember_prompted,omitempty"`
		Stores           map[string]VaultStoreDTO `yaml:"stores,omitempty"`
	}
	//xops:dto
	VaultStoreDTO struct {
		Kind    string              `yaml:"kind"`
		Path    string              `yaml:"path,omitempty"`
		Command string              `yaml:"command,omitempty"`
		Args    []string            `yaml:"args,omitempty"`
		Timeout *algebraic.Duration `yaml:"timeout,omitempty"`
	}
	//xops:dto
	PolicyConfigDTO struct {
		CLIDefault string              `yaml:"cli_default,omitempty"`
		MCPDefault string              `yaml:"mcp_default,omitempty"`
		Guardrail  *GuardrailConfigDTO `yaml:"guardrail,omitempty"`
	}
	//xops:dto
	// NodeOverrideDTO 描述单条节点通配符护栏覆写配置（兼容标量简写 "safe" 与完整映射 {approval_threshold, decision_floor}）。
	NodeOverrideDTO struct {
		ApprovalThreshold string `yaml:"approval_threshold,omitempty"`
		DecisionFloor     string `yaml:"decision_floor,omitempty"`
	}
	//xops:dto
	GuardrailConfigDTO struct {
		ApprovalThreshold string                     `yaml:"approval_threshold,omitempty"`
		NoElicitFallback  string                     `yaml:"no_elicit_fallback,omitempty"`
		AuditLog          string                     `yaml:"audit_log,omitempty"`
		ProtectedPaths    []string                   `yaml:"protected_paths,omitempty"`
		NodeOverrides     map[string]NodeOverrideDTO `yaml:"node_overrides,omitempty"`
		ApprovalTTL       *algebraic.Duration        `yaml:"approval_ttl,omitempty"`
	}
)

// UnmarshalYAML 解析节点护栏覆写项：支持标量阈值简写（如 "safe"）与完整映射（approval_threshold / decision_floor），
// 对未知字段、重复键或空值严格失败关闭。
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

// DecodeNodeOverridesDTO 校验并将 YAML node_overrides 映射确定性折叠为不可变 security.NodeOverrides 格集合。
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

// EncodeNodeOverridesDTO 将不可变 security.NodeOverrides 无损编码为 YAML DTO 映射（空集合返回 nil）。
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
	if !isEmptyOrIn(v.RememberPrompted, "always", "ask", "never") {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "vault.remember_prompted"), i18n.BoundStr("value", v.RememberPrompted))
	}
	for name, st := range v.Stores {
		if strings.TrimSpace(name) == "" || !isIn(st.Kind, "offline_aead", "os_keychain", "external_helper", "none") {
			return i18n.E(i18n.KeyHostYAMLVaultStoreInvalid, i18n.BoundStr("name", name), i18n.BoundStr("kind", st.Kind))
		}
		if st.Timeout != nil && !st.Timeout.IsPositive() {
			return i18n.E(i18n.KeyHostDurationMustBePositive, i18n.BoundStr("field", "vault.stores."+name+".timeout"))
		}
	}
	if v.DefaultStore != "" && len(v.Stores) > 0 {
		if _, ok := v.Stores[v.DefaultStore]; !ok {
			return i18n.E(i18n.KeyHostYAMLVaultDefaultUndeclared, i18n.BoundStr("store", v.DefaultStore))
		}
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
		if !isEmptyOrIn(g.ApprovalThreshold, "safe", "moderate", "dangerous", "critical") ||
			!isEmptyOrIn(g.NoElicitFallback, "deny", "challenge") {
			return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail"))
		}
		if g.ApprovalTTL != nil && !g.ApprovalTTL.IsPositive() {
			return i18n.E(i18n.KeyHostDurationMustBePositive, i18n.Str("field", "policy.guardrail.approval_ttl"))
		}
		if _, err := DecodeNodeOverridesDTO(g.NodeOverrides); err != nil {
			return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "policy.guardrail.node_overrides"))
		}
	}
	return nil
}
