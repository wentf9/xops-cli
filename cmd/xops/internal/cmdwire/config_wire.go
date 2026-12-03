package cmdwire

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RuntimeMode 区分主组合根的 CLI 操作员模式与 MCP 严格沙箱模式。
type RuntimeMode uint8

const (
	// RuntimeModeCLI 表示标准交互式/命令行操作员模式。
	RuntimeModeCLI RuntimeMode = iota + 1
	// RuntimeModeMCP 表示零 OperatorReadFS、强制只读 Vault 的严格代理模式。
	RuntimeModeMCP
)

// ResolvedPolicyConfig 保存从持久化 ConfigDocument 解码并归并后的生效策略、统一 DNS、顶层只读 AdHoc 规则、选项层与审计落盘位置。
type ResolvedPolicyConfig struct {
	Profile          engine.PolicyProfile
	Guardrail        engine.GuardrailConfig
	DNSConfig        domdns.Config
	AdHocRules       inventory.AdHocRuleSet
	GlobalOptions    option.OptionLayer
	DefaultExecution algebraic.Option[execution.LaunchProfile]
	AuditRootDir     pathalg.LocalDir
	AuditFileOpt     algebraic.Option[pathalg.LocalRootedDest]
}

// ResolveDocumentConfig 将持久化 YAML vNext ConfigDocument 解码为运行期统一 DNS 配置、顶层只读 AdHoc 规则、
// 全局选项、默认执行配置、生效 PolicyProfile、GuardrailConfig 与受控审计日志存储位置。
func ResolveDocumentConfig(
	doc store.ConfigDocument,
	cliOverride engine.PolicyProfile,
	mode RuntimeMode,
	stateDir, homeDir pathalg.LocalDir,
) (ResolvedPolicyConfig, error) {
	dnsCfg, err := decodeDNSConfig(doc.DNS)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	adHocRules, err := decodeAdHocRules(doc.AdHocRules)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	globalOpts, err := decodeGlobalOptions(doc.Options)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	defaultExec, err := decodeDefaultExecution(doc.Execution)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	profile, err := resolveEffectiveProfile(cliOverride, doc.Policy, mode)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	guardrail, err := buildGuardrailFromPolicy(doc.Policy)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	auditRoot, auditFileOpt, err := ResolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return ResolvedPolicyConfig{}, err
	}
	return ResolvedPolicyConfig{
		Profile:          profile,
		Guardrail:        guardrail,
		DNSConfig:        dnsCfg,
		AdHocRules:       adHocRules,
		GlobalOptions:    globalOpts,
		DefaultExecution: defaultExec,
		AuditRootDir:     auditRoot,
		AuditFileOpt:     auditFileOpt,
	}, nil
}

func decodeAdHocRules(dtos []store.AdHocRuleDTO) (inventory.AdHocRuleSet, error) {
	rules, err := store.DecodeAdHocRulesDTO(dtos)
	if err != nil {
		return inventory.EmptyAdHocRuleSet(), i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "adhoc_rules"))
	}
	return rules, nil
}

func decodeDNSConfig(dto *store.DNSConfigDTO) (domdns.Config, error) {
	cfg, err := store.DecodeDNSConfigDTO(dto)
	if err != nil {
		var zero domdns.Config
		return zero, i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "dns"))
	}
	return cfg, nil
}

func decodeDefaultExecution(dto *store.LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	if dto == nil {
		return algebraic.None[execution.LaunchProfile](), nil
	}
	prof, err := store.DecodeLaunchProfileDTO(dto)
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "execution"))
	}
	return prof, nil
}

func decodeGlobalOptions(dto *store.OptionLayerDTO) (option.OptionLayer, error) {
	if dto == nil {
		return option.UnsetOptionLayer(), nil
	}
	layer, err := store.DecodeOptionLayerDTO(dto)
	if err != nil {
		return option.UnsetOptionLayer(), i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "options"))
	}
	return layer, nil
}

func resolveEffectiveProfile(cliOverride engine.PolicyProfile, pol *store.PolicyConfigDTO, mode RuntimeMode) (engine.PolicyProfile, error) {
	if cliOverride.IsValid() {
		return cliOverride, nil
	}
	raw := ""
	field := "policy.cli_default"
	if pol != nil {
		if mode == RuntimeModeMCP {
			raw = strings.TrimSpace(pol.MCPDefault)
			field = "policy.mcp_default"
		} else {
			raw = strings.TrimSpace(pol.CLIDefault)
		}
	}
	if raw != "" {
		parsed, err := engine.ParsePolicyProfile(raw)
		if err != nil {
			return engine.PolicyProfileInvalid, i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		return parsed, nil
	}
	if mode == RuntimeModeMCP {
		return engine.PolicyProfileStrictAgent, nil
	}
	return engine.PolicyProfileDirectOperator, nil
}

func buildGuardrailFromPolicy(pol *store.PolicyConfigDTO) (engine.GuardrailConfig, error) {
	cfg := engine.DefaultGuardrailConfig()
	if pol == nil || pol.Guardrail == nil {
		return cfg, nil
	}
	g := pol.Guardrail
	if err := applyGuardrailScalars(&cfg, g); err != nil {
		return engine.GuardrailConfig{}, err
	}
	if len(g.ProtectedPaths) > 0 {
		cfg.ProtectedPatterns = slices.Clone(g.ProtectedPaths)
	}
	if len(g.BlockedPatterns) > 0 {
		cfg.BlockedPatterns = slices.Clone(g.BlockedPatterns)
	}
	if len(g.NodeOverrides) > 0 {
		ov, err := store.DecodeNodeOverridesDTO(g.NodeOverrides)
		if err != nil {
			return engine.GuardrailConfig{}, i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "policy.guardrail.node_overrides"))
		}
		cfg.NodeOverrides = algebraic.Some(ov)
	}
	if g.ApprovalTTL != nil {
		cfg.ApprovalTTL = algebraic.Some(*g.ApprovalTTL)
	}
	return cfg, nil
}

func applyGuardrailScalars(cfg *engine.GuardrailConfig, g *store.GuardrailConfigDTO) error {
	if raw := strings.TrimSpace(g.ApprovalThreshold); raw != "" {
		lvl, err := security.ParseRiskLevel(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "policy.guardrail.approval_threshold"), i18n.BoundStr("value", raw))
		}
		cfg.ApprovalThreshold = lvl
	}
	if raw := strings.TrimSpace(g.NoElicitFallback); raw != "" {
		fb, err := engine.ParseNoElicitFallback(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "policy.guardrail.no_elicit_fallback"), i18n.BoundStr("value", raw))
		}
		cfg.NoElicitFallback = fb
	}
	return nil
}
