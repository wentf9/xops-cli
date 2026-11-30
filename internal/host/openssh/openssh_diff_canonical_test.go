package openssh_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"go.uber.org/goleak"
)

// TestSSHG_DifferentialCanonicalAndForwardAgentAllowlist 使用受控核心键白名单 + 值归一化，
// 与真实 /usr/bin/ssh -G 差分校验 5 项 Canonicalize*、四态 ForwardAgentSpec 以及 Match canonical / !canonical / final；
// 显式排除随 OpenSSH 版本漂移的默认算法列表，本机缺少真实 ssh 二进制时平滑跳过。
func TestSSHG_DifferentialCanonicalAndForwardAgentAllowlist(t *testing.T) {
	defer goleak.VerifyNone(t)
	sshBin := requireRealOpenSSHClient(t)

	t.Run("Canonicalize5OptionsAndFirstWins", func(t *testing.T) {
		verifyDiffCanonicalize5Options(t, sshBin)
	})
	t.Run("ForwardAgentSpecAllVariants", func(t *testing.T) {
		verifyDiffForwardAgentSpecVariants(t, sshBin)
	})
	t.Run("MatchCanonicalNegatedAndFinalOrdering", func(t *testing.T) {
		verifyDiffMatchCanonicalNegatedAndFinal(t, sshBin)
	})
	t.Run("UnmatchedInvalidCanonicalizeFailsAtParseTime", func(t *testing.T) {
		verifyDiffUnmatchedInvalidCanonicalize(t, sshBin)
	})
}

func verifyDiffCanonicalize5Options(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	cfgPath := filepath.Join(dir, "canon5.conf")
	writeTestFile(t, cfgPath, `
Host canon-always
  HostName 192.0.2.41
  User ops
  CanonicalizeHostname always
  CanonicalDomains corp.example dev.example
  CanonicalizeMaxDots 64
  CanonicalizeFallbackLocal no
  CanonicalizePermittedCNAMEs *.a.example,*.b.example:*.c.example *.d.example:*.e.example

Host canon-none
  HostName 192.0.2.42
  User ops
  CanonicalizeHostname no
  CanonicalDomains none
  CanonicalizeMaxDots 0
  CanonicalizeFallbackLocal yes
  CanonicalizePermittedCNAMEs none

Host *
  CanonicalizeHostname yes
  CanonicalDomains ignored.example
  CanonicalizeMaxDots 2
  CanonicalizeFallbackLocal yes
  CanonicalizePermittedCNAMEs *.ignored.example:*.target.example
`)
	keys := []string{
		"hostname", "port", "user",
		"canonicalizehostname", "canonicaldomains", "canonicalizemaxdots",
		"canonicalizefallbacklocal", "canonicalizepermittedcnames",
	}
	for _, tc := range []struct {
		alias         string
		canonicalPass bool
	}{
		{"canon-always", true},
		{"canon-none", false},
	} {
		dump := runSSHGDump(t, sshBin, cfgPath, tc.alias)
		eff := resolveDiffPolicyWithPass(t, cfgPath, tc.alias, tc.canonicalPass)
		assertDiffCoreAllowlist(t, tc.alias, eff, dump, keys)
	}
}

func verifyDiffForwardAgentSpecVariants(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	cfgPath := filepath.Join(dir, "fa_variants.conf")
	sockPath := filepath.ToSlash(filepath.Join(dir, "custom-agent.sock"))
	writeTestFile(t, cfgPath, `
Host fa-no
  HostName 192.0.2.51
  ForwardAgent no

Host fa-yes
  HostName 192.0.2.52
  ForwardAgent yes

Host fa-env
  HostName 192.0.2.53
  ForwardAgent $CUSTOM_AGENT_SOCK

Host fa-path
  HostName 192.0.2.54
  ForwardAgent `+sockPath+`

Host fa-tilde
  HostName 192.0.2.55
  ForwardAgent ~/xops-diff-agent.sock
`)
	keys := []string{"hostname", "port", "forwardagent"}
	for _, alias := range []string{"fa-no", "fa-yes", "fa-env", "fa-path", "fa-tilde"} {
		dump := runSSHGDump(t, sshBin, cfgPath, alias)
		eff := resolveDiffPolicy(t, cfgPath, alias)
		assertDiffCoreAllowlist(t, alias, eff, dump, keys)
	}
}

func verifyDiffMatchCanonicalNegatedAndFinal(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	keys := []string{
		"hostname", "port", "user", "batchmode",
		"serveraliveinterval", "serveralivecountmax", "forwardagent",
		"canonicalizehostname", "canonicaldomains", "canonicalizemaxdots",
		"canonicalizefallbacklocal", "canonicalizepermittedcnames",
	}

	// 1. 无规范化（CanonicalPass=false）：Match !canonical all 生效、Match canonical all 不生效。
	cfgPre := filepath.Join(dir, "pre_canon.conf")
	writeTestFile(t, cfgPre, `
Match !canonical all
  Port 2201
  ServerAliveInterval 31

Match canonical all
  Port 2202
  ServerAliveInterval 99

Host pre-box
  HostName 192.0.2.61
  User precanon
`)
	assertDiffCoreAllowlist(t, "pre-box", resolveDiffPolicyWithPass(t, cfgPre, "pre-box", false), runSSHGDump(t, sshBin, cfgPre, "pre-box"), keys)

	// 2. CanonicalizeHostname yes + 字面 IPv4 HostName（零外部 DNS 网络依赖却触发真实 OpenSSH post_canon=1）。
	cfgPost := filepath.Join(dir, "post_canon.conf")
	writeTestFile(t, cfgPost, `
Host 192.0.2.62
  Port 2262
  User ip-fallback

Host post-box
  HostName 192.0.2.62
  User alias-winner
  CanonicalizeHostname yes
  CanonicalDomains example.test

Match !canonical host post-box
  ForwardAgent yes

Match canonical host 192.0.2.62
  BatchMode yes
  ServerAliveInterval 44

Match final all
  ServerAliveCountMax 8
`)
	assertDiffCoreAllowlist(t, "post-box", resolveDiffPolicyWithPass(t, cfgPost, "post-box", true), runSSHGDump(t, sshBin, cfgPost, "post-box"), keys)

	// 3. Match canonical 与 Match final 两种前后声明顺序均与真实 ssh -G 一致。
	for _, tc := range []struct {
		name  string
		alias string
		cfg   string
	}{
		{
			name:  "canonical_before_final",
			alias: "ord-a",
			cfg:   "Match canonical all\n  User canon-first\nMatch final all\n  User final-second\n  Port 2263\nHost ord-a\n  HostName 192.0.2.63\n  CanonicalizeHostname yes\n",
		},
		{
			name:  "final_before_canonical",
			alias: "ord-b",
			cfg:   "Match final all\n  User final-first\n  Port 2264\nMatch canonical all\n  User canon-second\nHost ord-b\n  HostName 192.0.2.64\n  CanonicalizeHostname yes\n",
		},
		{
			name:  "final_without_canon_hostname",
			alias: "ord-c",
			cfg:   "Match !canonical final host *\n  ServerAliveCountMax 9\nMatch canonical all\n  Port 2288\nMatch final all\n  User final-winner\nHost ord-c\n  HostName 192.0.2.65\n  CanonicalizeHostname no\n",
		},
	} {
		p := filepath.Join(dir, tc.name+".conf")
		writeTestFile(t, p, tc.cfg)
		assertDiffCoreAllowlist(t, tc.name, resolveDiffPolicyWithPass(t, p, tc.alias, false), runSSHGDump(t, sshBin, p, tc.alias), keys)
	}
}

func verifyDiffUnmatchedInvalidCanonicalize(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	badLines := []string{
		"CanonicalizeHostname bogus",
		"CanonicalizeMaxDots -1",
		"CanonicalizeFallbackLocal bogus",
		"CanonicalizePermittedCNAMEs invalidrule",
	}
	for i, bad := range badLines {
		cfg := filepath.Join(dir, "bad_canon_"+strconv.Itoa(i)+".conf")
		writeTestFile(t, cfg, "Host ok\n  HostName 192.0.2.1\nHost unmatched\n  "+bad+"\n")
		if _, sshErr := runSSHCommandWithFiles(t, sshBin, "-F", cfg, "-G", "ok"); sshErr == nil {
			t.Fatalf("预期 ssh -G 拒绝未命中块中的非法规范化指令 %q", bad)
		}
		if _, err := newDiffSource(t, cfg).ResolveTier4(context.Background(), mustOrigHost(t, "ok"), algebraic.None[netaddr.Endpoint]()); !errors.Is(err, openssh.ErrInvalidConfig) {
			t.Fatalf("未命中块中非法规范化指令 %q 期望 ErrInvalidConfig，实际=%v", bad, err)
		}
	}
}

func resolveDiffPolicyWithPass(t *testing.T, cfgPath, alias string, canonicalPass bool) option.EffectivePolicy {
	t.Helper()
	target := mustOrigHost(t, alias)
	layer, err := newDiffSource(t, cfgPath).ResolveTier4WithOptions(
		context.Background(), target, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{CanonicalPass: canonicalPass},
	)
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(%s, canonical=%v) 失败: %v", alias, canonicalPass, err)
	}
	eff, err := option.ResolveEffectivePolicyWithOriginalHost(
		option.OriginOpenSSHVirtual, target, netaddr.DefaultSSHPort,
		option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), layer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost(%s) 失败: %v", alias, err)
	}
	return eff
}

// assertDiffCoreAllowlist 对受控核心键白名单执行跨 OpenSSH 版本的值归一化差分比对
// （不比对随版本漂移的默认算法列表）。
func assertDiffCoreAllowlist(t *testing.T, label string, eff option.EffectivePolicy, dump sshGDump, allowKeys []string) {
	t.Helper()
	for _, key := range allowKeys {
		got := normalizeEffectiveCoreValue(t, eff, key)
		want := normalizeSSHGCoreValue(t, dump, key)
		if got != want {
			t.Fatalf("%s 白名单键 %s 差分失配: xops=%q ssh-G=%q (raw=%q)", label, key, got, want, dump.single[key])
		}
	}
}

func normalizeEffectiveCoreValue(t *testing.T, eff option.EffectivePolicy, key string) string {
	t.Helper()
	switch key {
	case "hostname":
		return strings.ToLower(eff.Endpoint().Host().String())
	case "port":
		return strconv.Itoa(int(eff.Endpoint().Port()))
	case "user":
		if u, ok := eff.User().Get(); ok {
			return u.String()
		}
		return ""
	case "batchmode":
		return boolToYesNo(eff.BatchMode())
	case "serveraliveinterval":
		return strconv.FormatInt(int64(eff.ServerAliveInterval().Std().Seconds()), 10)
	case "serveralivecountmax":
		return strconv.FormatUint(uint64(eff.ServerAliveCountMax()), 10)
	case "forwardagent":
		return normalizeForwardAgentForDiff(eff.ForwardAgentSpec().String())
	case "canonicalizehostname":
		return eff.CanonicalizeHostname().String()
	case "canonicaldomains":
		return canonicalListOrNone(eff.CanonicalDomains().IsSet(), eff.CanonicalDomains().String())
	case "canonicalizemaxdots":
		return strconv.Itoa(eff.CanonicalizeMaxDots())
	case "canonicalizefallbacklocal":
		return boolToYesNo(eff.CanonicalizeFallbackLocal())
	case "canonicalizepermittedcnames":
		return canonicalListOrNone(eff.CanonicalizePermittedCNAMEs().IsSet(), eff.CanonicalizePermittedCNAMEs().String())
	default:
		t.Fatalf("未登记受控白名单键: %q", key)
		return ""
	}
}

func normalizeSSHGCoreValue(t *testing.T, dump sshGDump, key string) string {
	t.Helper()
	raw := strings.TrimSpace(dump.single[key])
	switch key {
	case "hostname":
		return strings.ToLower(raw)
	case "port", "user", "serveraliveinterval", "serveralivecountmax", "canonicalizemaxdots":
		return raw
	case "batchmode", "canonicalizefallbacklocal":
		return boolToYesNo(parseSSHGBool(t, key, raw))
	case "forwardagent":
		return normalizeForwardAgentForDiff(raw)
	case "canonicalizehostname":
		m, err := option.ParseCanonicalizeMode(raw)
		if err != nil {
			t.Fatalf("解析 ssh -G canonicalizehostname=%q 失败: %v", raw, err)
		}
		return m.String()
	case "canonicaldomains", "canonicalizepermittedcnames":
		if raw == "" || strings.EqualFold(raw, "none") {
			return "none"
		}
		return strings.ToLower(strings.Join(strings.Fields(raw), " "))
	default:
		t.Fatalf("未登记受控白名单键: %q", key)
		return ""
	}
}

func normalizeForwardAgentForDiff(raw string) string {
	v := strings.TrimSpace(raw)
	switch strings.ToLower(v) {
	case "yes", "true":
		return "yes"
	case "no", "false":
		return "no"
	}
	if rest, ok := strings.CutPrefix(v, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			v = filepath.Join(home, rest)
		}
	}
	return filepath.ToSlash(v)
}

func boolToYesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func canonicalListOrNone(isSet bool, val string) string {
	if !isSet || strings.TrimSpace(val) == "" {
		return "none"
	}
	return strings.ToLower(strings.Join(strings.Fields(val), " "))
}
