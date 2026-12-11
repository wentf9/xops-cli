package main

import (
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/host/store"
)

type guardrailResolveCase struct {
	name          string
	mode          runtimeMode
	policy        *store.PolicyConfigDTO
	wantThreshold security.RiskLevel
	wantProfile   engine.PolicyProfile
	wantProtected []string
	wantBlocked   []string
	wantHasOv     bool
	wantHasTTL    bool
	wantErr       bool
}

func TestResolveDocumentConfig_GuardrailAndProfileMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)

	if got := engine.DefaultGuardrailConfig().ApprovalThreshold; got != security.RiskModerate {
		t.Fatalf("engine.DefaultGuardrailConfig().ApprovalThreshold = %v, 期望维持 RiskModerate", got)
	}
	if got := engine.DefaultGuardrailConfig().ProtectedPatterns; !slices.Equal(got, []string{"/etc/**", "C:/Windows/**"}) {
		t.Fatalf("engine.DefaultGuardrailConfig().ProtectedPatterns = %v, 期望 [/etc/** C:/Windows/**]", got)
	}

	stateDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir(stateDir): %v", err)
	}
	homeDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir(homeDir): %v", err)
	}

	for _, tc := range guardrailResolveTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertResolveGuardrailCase(t, tc, stateDir, homeDir)
		})
	}
}

func assertResolveGuardrailCase(t *testing.T, tc guardrailResolveCase, stateDir, homeDir pathalg.LocalDir) {
	t.Helper()
	doc := store.ConfigDocument{Policy: tc.policy}
	got, err := resolveDocumentConfig(doc, engine.PolicyProfileInvalid, tc.mode, stateDir, homeDir)
	if tc.wantErr {
		if err == nil {
			t.Fatalf("期望返回配置校验错误，实际成功: %+v", got.Guardrail)
		}
		return
	}
	if err != nil {
		t.Fatalf("resolveDocumentConfig 失败: %v", err)
	}
	if got.Guardrail.ApprovalThreshold != tc.wantThreshold {
		t.Fatalf("ApprovalThreshold = %v, 期望 %v", got.Guardrail.ApprovalThreshold, tc.wantThreshold)
	}
	if got.Profile != tc.wantProfile {
		t.Fatalf("Profile = %v, 期望 %v", got.Profile, tc.wantProfile)
	}
	if len(tc.wantProtected) > 0 && !slices.Equal(got.Guardrail.ProtectedPatterns, tc.wantProtected) {
		t.Fatalf("ProtectedPatterns = %v, 期望 %v", got.Guardrail.ProtectedPatterns, tc.wantProtected)
	}
	if len(tc.wantBlocked) > 0 && !slices.Equal(got.Guardrail.BlockedPatterns, tc.wantBlocked) {
		t.Fatalf("BlockedPatterns = %v, 期望 %v", got.Guardrail.BlockedPatterns, tc.wantBlocked)
	}
	if got.Guardrail.NodeOverrides.IsSome() != tc.wantHasOv {
		t.Fatalf("NodeOverrides.IsSome() = %v, 期望 %v", got.Guardrail.NodeOverrides.IsSome(), tc.wantHasOv)
	}
	if got.Guardrail.ApprovalTTL.IsSome() != tc.wantHasTTL {
		t.Fatalf("ApprovalTTL.IsSome() = %v, 期望 %v", got.Guardrail.ApprovalTTL.IsSome(), tc.wantHasTTL)
	}
}

func guardrailResolveTestCases() []guardrailResolveCase {
	ttl := algebraic.FromStdDuration(3 * time.Minute)
	return []guardrailResolveCase{
		{
			name:          "mcp_nil_policy_defaults_to_strict_agent_and_moderate",
			mode:          runtimeModeMCP,
			policy:        nil,
			wantThreshold: security.RiskModerate,
			wantProfile:   engine.PolicyProfileStrictAgent,
		},
		{
			name:          "mcp_nil_guardrail_honors_mcp_default",
			mode:          runtimeModeMCP,
			policy:        &store.PolicyConfigDTO{MCPDefault: "strict_agent"},
			wantThreshold: security.RiskModerate,
			wantProfile:   engine.PolicyProfileStrictAgent,
		},
		{
			name: "mcp_full_guardrail_fields_preserved",
			mode: runtimeModeMCP,
			policy: &store.PolicyConfigDTO{
				Guardrail: &store.GuardrailConfigDTO{
					ApprovalThreshold: "dangerous",
					ProtectedPaths:    []string{"/etc/**"},
					BlockedPatterns:   []string{"rm -rf /*"},
					NodeOverrides: map[string]store.NodeOverrideDTO{
						"prod-*": {ApprovalThreshold: "safe", DecisionFloor: "need_approval"},
					},
					ApprovalTTL: &ttl,
				},
			},
			wantThreshold: security.RiskDangerous,
			wantProfile:   engine.PolicyProfileStrictAgent,
			wantProtected: []string{"/etc/**"},
			wantBlocked:   []string{"rm -rf /*"},
			wantHasOv:     true,
			wantHasTTL:    true,
		},
		{
			name: "mcp_invalid_threshold_fails_closed",
			mode: runtimeModeMCP,
			policy: &store.PolicyConfigDTO{
				Guardrail: &store.GuardrailConfigDTO{
					ApprovalThreshold: "critical",
				},
			},
			wantErr: true,
		},
		{
			name: "mcp_invalid_node_override_fails_closed",
			mode: runtimeModeMCP,
			policy: &store.PolicyConfigDTO{
				Guardrail: &store.GuardrailConfigDTO{
					NodeOverrides: map[string]store.NodeOverrideDTO{
						"prod-*": {ApprovalThreshold: "safe", DecisionFloor: "allow_all"},
					},
				},
			},
			wantErr: true,
		},
		{
			name:          "cli_nil_policy_defaults_to_direct_operator_and_moderate",
			mode:          runtimeModeCLI,
			policy:        nil,
			wantThreshold: security.RiskModerate,
			wantProfile:   engine.PolicyProfileDirectOperator,
		},
		{
			name:          "cli_nil_guardrail_honors_cli_default_strict",
			mode:          runtimeModeCLI,
			policy:        &store.PolicyConfigDTO{CLIDefault: "strict"},
			wantThreshold: security.RiskModerate,
			wantProfile:   engine.PolicyProfileStrictOperator,
		},
		{
			name: "cli_explicit_threshold_dangerous",
			mode: runtimeModeCLI,
			policy: &store.PolicyConfigDTO{
				Guardrail: &store.GuardrailConfigDTO{
					ApprovalThreshold: "dangerous",
				},
			},
			wantThreshold: security.RiskDangerous,
			wantProfile:   engine.PolicyProfileDirectOperator,
		},
		{
			name:          "zero_mode_nil_policy_defaults_to_direct_operator",
			mode:          runtimeMode(0),
			policy:        nil,
			wantThreshold: security.RiskModerate,
			wantProfile:   engine.PolicyProfileDirectOperator,
		},
	}
}

func TestResolveDocumentConfig_RememberPromptedMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	stateDir, _ := pathalg.ParseLocalDir(t.TempDir())
	homeDir, _ := pathalg.ParseLocalDir(t.TempDir())

	cases := []struct {
		name    string
		mode    runtimeMode
		vault   *store.VaultConfigDTO
		want    inventory.RememberPromptedMode
		wantErr bool
	}{
		{name: "cli_nil_vault_defaults_ask", mode: runtimeModeCLI, vault: nil, want: inventory.RememberAsk},
		{name: "cli_empty_defaults_ask", mode: runtimeModeCLI, vault: &store.VaultConfigDTO{}, want: inventory.RememberAsk},
		{name: "cli_always", mode: runtimeModeCLI, vault: &store.VaultConfigDTO{RememberPrompted: "always"}, want: inventory.RememberAlways},
		{name: "cli_never", mode: runtimeModeCLI, vault: &store.VaultConfigDTO{RememberPrompted: "never"}, want: inventory.RememberNever},
		{name: "cli_invalid_fails_closed", mode: runtimeModeCLI, vault: &store.VaultConfigDTO{RememberPrompted: "bogus"}, wantErr: true},
		{name: "mcp_forces_never_even_if_always", mode: runtimeModeMCP, vault: &store.VaultConfigDTO{RememberPrompted: "always"}, want: inventory.RememberNever},
		{name: "mcp_nil_vault_forces_never", mode: runtimeModeMCP, vault: nil, want: inventory.RememberNever},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := store.ConfigDocument{Vault: tc.vault}
			got, err := resolveDocumentConfig(doc, engine.PolicyProfileInvalid, tc.mode, stateDir, homeDir)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望返回错误，实际成功: %v", got.RememberPrompted)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveDocumentConfig: %v", err)
			}
			if got.RememberPrompted != tc.want {
				t.Fatalf("RememberPrompted = %v, 期望 %v", got.RememberPrompted, tc.want)
			}
		})
	}
}

func TestResolveDocumentConfig_AuditCommandMode(t *testing.T) {
	defer goleak.VerifyNone(t)
	stateDir, _ := pathalg.ParseLocalDir(t.TempDir())
	homeDir, _ := pathalg.ParseLocalDir(t.TempDir())

	cases := []struct {
		name     string
		raw      string
		wantSome bool
		want     security.AuditCommandMode
		wantErr  bool
	}{
		{name: "empty_unset_defaults_downstream", raw: "", wantSome: false},
		{name: "redacted", raw: "redacted", wantSome: true, want: security.AuditCommandModeRedacted},
		{name: "full", raw: "FULL", wantSome: true, want: security.AuditCommandModeFull},
		{name: "off", raw: "off", wantSome: true, want: security.AuditCommandModeOff},
		{name: "invalid_fails_closed", raw: "plaintext", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertAuditCommandModeCase(t, stateDir, homeDir, tc.raw, tc.wantSome, tc.want, tc.wantErr)
		})
	}
}

func assertAuditCommandModeCase(
	t *testing.T,
	stateDir, homeDir pathalg.LocalDir,
	raw string,
	wantSome bool,
	want security.AuditCommandMode,
	wantErr bool,
) {
	t.Helper()
	doc := store.ConfigDocument{
		Policy: &store.PolicyConfigDTO{
			Guardrail: &store.GuardrailConfigDTO{AuditCommandMode: raw},
		},
	}
	got, err := resolveDocumentConfig(doc, engine.PolicyProfileInvalid, runtimeModeCLI, stateDir, homeDir)
	if wantErr {
		if err == nil {
			t.Fatalf("期望非法 audit_command_mode 返回错误，实际成功: %+v", got.Guardrail.AuditCommandMode)
		}
		return
	}
	if err != nil {
		t.Fatalf("resolveDocumentConfig: %v", err)
	}
	v, ok := got.Guardrail.AuditCommandMode.Get()
	if ok != wantSome || (ok && v != want) {
		t.Fatalf("AuditCommandMode = (%v, %v), want (%v, %v)", v, ok, want, wantSome)
	}
}

func TestResolveDocumentConfig_ProtectedPathsExplicitEmptyClearsDefaults(t *testing.T) {
	defer goleak.VerifyNone(t)
	stateDir, _ := pathalg.ParseLocalDir(t.TempDir())
	homeDir, _ := pathalg.ParseLocalDir(t.TempDir())

	omittedDoc := store.ConfigDocument{
		Policy: &store.PolicyConfigDTO{Guardrail: &store.GuardrailConfigDTO{ApprovalThreshold: "moderate"}},
	}
	gotOmitted, err := resolveDocumentConfig(omittedDoc, engine.PolicyProfileInvalid, runtimeModeCLI, stateDir, homeDir)
	if err != nil {
		t.Fatalf("resolveDocumentConfig(omitted): %v", err)
	}
	if !slices.Equal(gotOmitted.Guardrail.ProtectedPatterns, []string{"/etc/**", "C:/Windows/**"}) {
		t.Fatalf("省略 protected_paths 应保留默认，实际=%v", gotOmitted.Guardrail.ProtectedPatterns)
	}

	clearedDoc := store.ConfigDocument{
		Policy: &store.PolicyConfigDTO{Guardrail: &store.GuardrailConfigDTO{ProtectedPaths: []string{}}},
	}
	gotCleared, err := resolveDocumentConfig(clearedDoc, engine.PolicyProfileInvalid, runtimeModeCLI, stateDir, homeDir)
	if err != nil {
		t.Fatalf("resolveDocumentConfig(cleared): %v", err)
	}
	if len(gotCleared.Guardrail.ProtectedPatterns) != 0 {
		t.Fatalf("显式 protected_paths: [] 应清空默认受保护路径，实际=%v", gotCleared.Guardrail.ProtectedPatterns)
	}
}
