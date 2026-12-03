package main

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

// TestADR021_AdHocRulesLongestMatchAndINVE2StrippingE2E 端到端验证顶层只读 adhoc_rules 与 INV-E2 凭据防线：
//  1. CIDR 最长前缀（/26 胜出 /24）与域名标签边界最长后缀（prod.canary.internal 胜出 internal，不误伤 notprod.canary.internal）；
//  2. AdHocRule 命中无 IdentityRef 模板时严禁回落 Graph.DefaultIdentity；
//  3. -o HostName、-l、-p 与 --dns-server（针对域名目标）四维覆写严格剥离 Vault 认证与提权密码；
//     字面 IP 目标叠加 --dns-server 仍保留作用域内凭据。
func TestADR021_AdHocRulesLongestMatchAndINVE2StrippingE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"db.prod.canary.internal": netip.MustParseAddr("198.51.100.150"),
	})
	overrideDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"db.prod.canary.internal": netip.MustParseAddr("203.0.113.99"),
	})

	writeConfigYAML(t, xopsHome, buildAdHocRulesINVE2ConfigYAML(cfgDNSAddr))

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	wantPassRef, _ := secret.ParseRef("offline/adhoc-pw")
	wantPrivRef, _ := secret.ParseRef("offline/adhoc-sudo")

	assertAdHocLongestPrefixAndSuffix(t, ctx, rt.engine, wantPassRef, wantPrivRef)
	assertAdHocINVE2CLIOverrides(t, ctx, rt.engine, wantPassRef)

	// --dns-server 覆写：域名目标触发 hasDNSOverride && IsDNS() 剥离凭据；字面 IP 目标保留凭据。
	rtDNSOv, err := wireRuntime(ctx, cli.EngineInitOptions{
		DNSServers: []string{overrideDNSAddr},
	}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI --dns-server): %v", err)
	}
	defer func() { _ = rtDNSOv.Close(ctx) }()
	assertAdHocINVE2DNSOverride(t, ctx, rtDNSOv.engine, wantPassRef, wantPrivRef)
}

func buildAdHocRulesINVE2ConfigYAML(cfgDNSAddr string) string {
	return `version: 2
revision: 1
dns:
  servers:
    - "` + cfgDNSAddr + `"
  fallback_to_system: false
  timeout: 2s
adhoc_rules:
  - name: broad-rule
    cidrs: ["198.51.100.0/24"]
    domains: ["internal"]
    profile: prof-broad-noid
  - name: narrow-rule
    cidrs: ["198.51.100.128/26"]
    domains: ["prod.canary.internal"]
    profile: prof-narrow-vault
inventory:
  default_identity: id-default
  known_stores: [offline]
  hosts:
    h-bastion:
      address: 10.90.0.254
      port: 22
  identities:
    id-default:
      user: def-forbidden
      auth:
        kind: password
        password_ref:
          store: offline
          item: default-pw
    id-narrow:
      user: corpops
      auth:
        kind: password
        password_ref:
          store: offline
          item: adhoc-pw
  profiles:
    prof-broad-noid:
      options:
        server_alive_count_max: 6
      tags: [broad]
    prof-narrow-vault:
      identity: id-narrow
      proxy:
        kind: jump
        hops: [bastion]
      privilege:
        method: sudo
      privilege_password_ref:
        store: offline
        item: adhoc-sudo
      tags: [narrow]
  nodes:
    bastion:
      host: h-bastion
      identity: id-default
`
}

func assertAdHocLongestPrefixAndSuffix(t *testing.T, ctx context.Context, eng *engine.Engine, wantPassRef, wantPrivRef secret.Ref) {
	t.Helper()
	// 1. CIDR 最长前缀 /26 胜出 /24，且域名最长后缀 prod.canary.internal 胜出 internal。
	for _, target := range []string{"198.51.100.150", "db.prod.canary.internal"} {
		res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target: target, AllowDNSResolve: true, AllowAdHocRules: true,
		})
		if err != nil {
			t.Fatalf("ResolveTarget(%q): %v", target, err)
		}
		mp, ok := res.MatchedAdHocProfile().Get()
		if !ok || mp.String() != "prof-narrow-vault" || res.Trace().PrimaryTier() != domdns.TierAdHocRule || res.Plan().Len() != 2 {
			t.Fatalf("narrow 规则(%q) 失配: prof=(%v,%v) tier=%s hops=%d", target, mp, ok, res.Trace().PrimaryTier(), res.Plan().Len())
		}
		leaf, _ := res.Plan().Target()
		assertHopHasVaultPasswordRef(t, target, leaf.Auth(), wantPassRef)
		if privRef, hasP := res.PrivilegePasswordRef().Get(); !hasP || !privRef.Equal(wantPrivRef) {
			t.Fatalf("narrow 规则(%q) 应保留提权密码引用: got=(%v,%v)", target, privRef, hasP)
		}
	}

	// 2. 宽 CIDR 与标签边界域名（notprod.canary.internal）命中 prof-broad-noid，绝不回落 default_identity。
	for _, target := range []string{"198.51.100.40", "notprod.canary.internal"} {
		res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target: target, AllowDNSResolve: true, AllowAdHocRules: true,
		})
		if err != nil {
			t.Fatalf("ResolveTarget(%q): %v", target, err)
		}
		mp, ok := res.MatchedAdHocProfile().Get()
		leaf, _ := res.Plan().Target()
		if !ok || mp.String() != "prof-broad-noid" || leaf.Username().String() == "def-forbidden" {
			t.Fatalf("broad 规则(%q) 失配或错落 default_identity: prof=(%v,%v) user=%s", target, mp, ok, leaf.Username())
		}
		assertHopHasNoVaultPasswordRef(t, target, leaf.Auth())
	}
}

func assertAdHocINVE2CLIOverrides(t *testing.T, ctx context.Context, eng *engine.Engine, wantPassRef secret.Ref) {
	t.Helper()
	evilHN, _ := option.ParseHostNameSpec("198.51.100.151")
	evilUser, _ := option.ParseUsername("attacker")
	cases := []struct {
		name string
		opts option.OptionLayer
	}{
		{"override_hostname", option.UnsetOptionLayer().WithHostName(evilHN)},
		{"override_user", option.UnsetOptionLayer().WithUser(evilUser)},
		{"override_port", option.UnsetOptionLayer().WithPort(2222)},
	}
	for _, tc := range cases {
		res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target: "198.51.100.150", CLIOptions: tc.opts, AllowDNSResolve: true, AllowAdHocRules: true,
		})
		if err != nil {
			t.Fatalf("INV-E2(%s): %v", tc.name, err)
		}
		leaf, _ := res.Plan().Target()
		assertHopHasNoVaultPasswordRef(t, tc.name, leaf.Auth())
		if res.PrivilegePasswordRef().IsSome() || res.MatchedAdHocProfile().IsSome() {
			t.Fatalf("INV-E2(%s) 必须剥离提权密码并清零 MatchedAdHocProfile: priv=%v prof=%v (ref=%s)",
				tc.name, res.PrivilegePasswordRef(), res.MatchedAdHocProfile(), wantPassRef)
		}
	}
}

func assertAdHocINVE2DNSOverride(t *testing.T, ctx context.Context, eng *engine.Engine, wantPassRef, wantPrivRef secret.Ref) {
	t.Helper()
	resDNS, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "db.prod.canary.internal", AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(dns override): %v", err)
	}
	leafDNS, _ := resDNS.Plan().Target()
	assertHopHasNoVaultPasswordRef(t, "dns_override_domain", leafDNS.Auth())
	if resDNS.PrivilegePasswordRef().IsSome() || resDNS.MatchedAdHocProfile().IsSome() {
		t.Fatalf("--dns-server 下域名 AdHocRule 必须剥离提权密码并清零 MatchedAdHocProfile: priv=%v prof=%v",
			resDNS.PrivilegePasswordRef(), resDNS.MatchedAdHocProfile())
	}

	resIP, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "198.51.100.150", AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(dns override ip): %v", err)
	}
	leafIP, _ := resIP.Plan().Target()
	assertHopHasVaultPasswordRef(t, "dns_override_ip_kept", leafIP.Auth(), wantPassRef)
	if privRef, ok := resIP.PrivilegePasswordRef().Get(); !ok || !privRef.Equal(wantPrivRef) {
		t.Fatalf("--dns-server 下字面 IP AdHocRule 应保留提权密码引用: got=(%v,%v)", privRef, ok)
	}
}

func assertHopHasVaultPasswordRef(t *testing.T, label string, auth inventory.AuthMethod, want secret.Ref) {
	t.Helper()
	pw, ok := auth.(*inventory.AuthPassword)
	if !ok {
		t.Fatalf("%s: 期望 *AuthPassword，实际=%T", label, auth)
	}
	got, hasRef := pw.PasswordRef().Get()
	if !hasRef || !got.Equal(want) {
		t.Fatalf("%s: PasswordRef 期望 %s，实际=(%v,%v)", label, want, got, hasRef)
	}
}

func assertHopHasNoVaultPasswordRef(t *testing.T, label string, auth inventory.AuthMethod) {
	t.Helper()
	if pw, ok := auth.(*inventory.AuthPassword); ok && pw.PasswordRef().IsSome() {
		t.Fatalf("%s: 不得携带 Vault PasswordRef，实际=%v", label, pw.PasswordRef())
	}
}
