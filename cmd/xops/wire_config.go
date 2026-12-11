package main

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

type runtimeMode uint8

const (
	runtimeModeCLI runtimeMode = iota + 1
	runtimeModeMCP
)

type resolvedPolicyConfig struct {
	Profile          engine.PolicyProfile
	Guardrail        engine.GuardrailConfig
	DNSConfig        domdns.Config
	AdHocRules       inventory.AdHocRuleSet
	GlobalOptions    option.OptionLayer
	DefaultExecution algebraic.Option[execution.LaunchProfile]
	RememberPrompted inventory.RememberPromptedMode
	AuditRootDir     pathalg.LocalDir
	AuditFileOpt     algebraic.Option[pathalg.LocalRootedDest]
}

func resolveDocumentConfig(
	doc store.ConfigDocument,
	cliOverride engine.PolicyProfile,
	mode runtimeMode,
	stateDir, homeDir pathalg.LocalDir,
) (resolvedPolicyConfig, error) {
	dnsCfg, err := decodeDNSConfig(doc.DNS)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	adHocRules, err := decodeAdHocRules(doc.AdHocRules)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	globalOpts, err := decodeGlobalOptions(doc.Options)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	defaultExec, err := decodeDefaultExecution(doc.Execution)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	profile, err := resolveEffectiveProfile(cliOverride, doc.Policy, mode)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	guardrail, err := buildGuardrailFromPolicy(doc.Policy)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	rememberMode, err := resolveRememberPromptedMode(doc.Vault, mode)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	auditRoot, auditFileOpt, err := resolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	return resolvedPolicyConfig{
		Profile:          profile,
		Guardrail:        guardrail,
		DNSConfig:        dnsCfg,
		AdHocRules:       adHocRules,
		GlobalOptions:    globalOpts,
		DefaultExecution: defaultExec,
		RememberPrompted: rememberMode,
		AuditRootDir:     auditRoot,
		AuditFileOpt:     auditFileOpt,
	}, nil
}

func resolveRememberPromptedMode(vault *store.VaultConfigDTO, mode runtimeMode) (inventory.RememberPromptedMode, error) {
	if mode == runtimeModeMCP {
		return inventory.RememberNever, nil
	}
	raw := ""
	if vault != nil {
		raw = strings.TrimSpace(vault.RememberPrompted)
	}
	if raw == "" {
		return inventory.RememberAsk, nil
	}
	parsed, err := engine.ParseRememberPromptedMode(raw)
	if err != nil {
		return inventory.RememberInvalid, i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "vault.remember_prompted"), i18n.BoundStr("value", raw))
	}
	return parsed, nil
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

func resolveEffectiveProfile(cliOverride engine.PolicyProfile, pol *store.PolicyConfigDTO, mode runtimeMode) (engine.PolicyProfile, error) {
	if cliOverride.IsValid() {
		return cliOverride, nil
	}
	raw := ""
	field := "policy.cli_default"
	if pol != nil {
		if mode == runtimeModeMCP {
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
	if mode == runtimeModeMCP {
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
	if g.ProtectedPaths != nil {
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
	if raw := strings.TrimSpace(g.AuditCommandMode); raw != "" {
		mode, err := security.ParseAuditCommandMode(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "policy.guardrail.audit_command_mode"), i18n.BoundStr("value", raw))
		}
		cfg.AuditCommandMode = algebraic.Some(mode)
	}
	return nil
}
