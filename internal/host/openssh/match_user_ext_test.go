package openssh_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestResolveTier4WithOptions_MatchUserOverridePrecedence 验证 Tier4ResolveOptions.User 透传语义：
//  1. 显式传入的 User（来自 CLI -l/user@ 或托管节点 Identity.User）优先于配置内 User 与本机 LocalUser；
//  2. Match user / Match !user 按生效用户精准匹配，非法零值 User 严格 fail-closed。
func TestResolveTier4WithOptions_MatchUserOverridePrecedence(t *testing.T) {
	defer goleak.VerifyNone(t)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, cfgPath, `
Host vm39
  HostName 10.0.0.1
  User defaultcfg

Match host 10.0.0.1 user root
  ConnectTimeout 7

Match host 10.0.0.1 !user root
  ConnectTimeout 19
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)

	ctx := context.Background()
	target, _ := option.ParseOriginalHost("vm39")
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	uRoot, _ := option.ParseUsername("root")
	uOps, _ := option.ParseUsername("ops")

	lRoot, err := src.ResolveTier4WithOptions(ctx, target, algebraic.Some(ep), ports.Tier4ResolveOptions{User: algebraic.Some(uRoot)})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(root): %v", err)
	}
	if got := lRoot.ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std().Seconds(); got != 7 {
		t.Fatalf("Match user root ConnectTimeout = %v, want 7", got)
	}

	lOps, err := src.ResolveTier4WithOptions(ctx, target, algebraic.Some(ep), ports.Tier4ResolveOptions{User: algebraic.Some(uOps)})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(ops): %v", err)
	}
	if got := lOps.ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std().Seconds(); got != 19 {
		t.Fatalf("Match !user root ConnectTimeout = %v, want 19", got)
	}

	// 无效零值 User 必须 fail-closed 拒绝。
	var zeroUser option.Username
	if _, err := src.ResolveTier4WithOptions(ctx, target, algebraic.Some(ep), ports.Tier4ResolveOptions{User: algebraic.Some(zeroUser)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("invalid override User = %v, want ErrInvalidArgument", err)
	}
}

// TestResolveTier4WithOptions_IPv6MatchNegationSymmetry 验证 Host / Match host / Match originalhost
// 对非规范 IPv6 字面量（含 ! 取反排除）执行对称规范化，且不误剥离 Host [2001:0db8::1] 字面方括号。
func TestResolveTier4WithOptions_IPv6MatchNegationSymmetry(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, cfgPath, `
Host [2001:0db8::1]
  ConnectTimeout 33

Match originalhost *,!2001:0db8::1
  ForwardAgent yes

Match host 2001:0DB8::1
  ConnectTimeout 12
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	ctx := context.Background()
	target, _ := option.ParseOriginalHost("2001:0db8::1")
	ep, _ := netaddr.ParseEndpoint("[2001:db8::1]:22")
	layer, err := src.ResolveTier4WithOptions(ctx, target, algebraic.Some(ep), ports.Tier4ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(ipv6): %v", err)
	}
	if fa, ok := layer.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		t.Fatalf("Match originalhost *,!2001:0db8::1 必须排除 2001:db8::1，不得开启 ForwardAgent: %+v", fa)
	}
	if got := layer.ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std().Seconds(); got != 12 {
		t.Fatalf("Match host 2001:0DB8::1 应命中 ConnectTimeout=12（且不被 Host [2001:0db8::1] 误匹配 33），实际=%v", got)
	}
}

// TestResolveTier4Match_ExplicitHostWildcardsCaseAndSecurityGuards 验证 ResolveTier4Match：
//  1. 字面量 Host、通配符 Host prod-* 与 Match host Prod-*（大小写不敏感）正确置位 MatchedExplicitHost；
//  2. Host Prod-* 保持上游 OpenSSH 大小写敏感（prod-1 不命中，Prod-1 命中）；
//  3. Host *（含 HostName 重写）、Host !foo *、Host **、Match user、Match all、Match final 绝不误置 MatchedExplicitHost。
func TestResolveTier4Match_ExplicitHostWildcardsCaseAndSecurityGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, cfgPath, `
Host bastion
  HostName 10.0.0.1

Host Prod-*
  Port 2201

Match host CaseMatch-*
  Port 2202

Host !exclude-me *
  ServerAliveInterval 15

Host **
  ServerAliveCountMax 2

Match user root
  ConnectTimeout 9

Host *
  HostName %h.fallback.internal

Match final host *.fallback.internal
  Port 2299
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	ctx := context.Background()
	uRoot, _ := option.ParseUsername("root")
	opts := ports.Tier4ResolveOptions{User: algebraic.Some(uRoot)}

	cases := []struct {
		target      string
		wantExpl    bool
		wantLiteral bool
	}{
		{"bastion", true, true},
		{"Prod-1", true, false},
		{"prod-1", false, false},         // Host 保持大小写敏感，且 Host * + Match final 不得反向污染 MatchedExplicitHost
		{"casematch-9", true, false},     // Match host 保持大小写不敏感
		{"192.0.2.99", false, false},     // Host * / Host !exclude-me * / Host ** / Match user root 均不得误提升
		{"arbitrary-host", false, false}, // Host * 重写 HostName 绝不误提升
	}
	for _, tc := range cases {
		orig, _ := option.ParseOriginalHost(tc.target)
		res, err := src.ResolveTier4Match(ctx, orig, algebraic.None[netaddr.Endpoint](), opts)
		if err != nil {
			t.Fatalf("ResolveTier4Match(%q): %v", tc.target, err)
		}
		if res.MatchedExplicitHost() != tc.wantExpl || res.MatchedLiteralAlias() != tc.wantLiteral {
			t.Fatalf("ResolveTier4Match(%q): got explicit=%v literal=%v pat=%q, want explicit=%v literal=%v",
				tc.target, res.MatchedExplicitHost(), res.MatchedLiteralAlias(), res.MatchedPattern(), tc.wantExpl, tc.wantLiteral)
		}
	}
}

// TestResolveTier4Match_HostStarAndTopLevelHostNameDoNotElevateMatchHost 验证 HostName 显式来源追踪：
//  1. Host * 或顶层 HostName 改写后的有效主机名绝不可令后续 Pass-1 Match host 误置 MatchedExplicitHost；
//  2. 外部注入 endpoint 同样不可令非直接匹配目标的 Match host 误置 MatchedExplicitHost；
//  3. 仅当目标直接匹配 Match host（含否定模式校验）或 HostName 来自显式匹配块时才置位。
func TestResolveTier4Match_HostStarAndTopLevelHostNameDoNotElevateMatchHost(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 场景 1：Host * 改写 HostName + Match host（关闭 AllowFullAdHocTier4=false 绕过）。
	dir1 := t.TempDir()
	cfg1 := filepath.Join(dir1, "config")
	writeTestFile(t, cfg1, `
Host app-*
  HostName %h.corp.internal

Host *
  HostName %h.corp.internal

Match host *.corp.internal
  Port 2222
`)
	src1 := newTestSource(t, cfg1, pathalg.SymlinkReject, 0)
	adHocTarget, _ := option.ParseOriginalHost("arbitrary-host")
	resAdHoc, err := src1.ResolveTier4Match(ctx, adHocTarget, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTier4Match(arbitrary-host): %v", err)
	}
	if resAdHoc.MatchedExplicitHost() || resAdHoc.MatchedLiteralAlias() {
		t.Fatalf("Host * + Match host 不得误置 MatchedExplicitHost: explicit=%v literal=%v pat=%q",
			resAdHoc.MatchedExplicitHost(), resAdHoc.MatchedLiteralAlias(), resAdHoc.MatchedPattern())
	}
	explicitTarget, _ := option.ParseOriginalHost("app-1")
	resExpl, err := src1.ResolveTier4Match(ctx, explicitTarget, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTier4Match(app-1): %v", err)
	}
	if !resExpl.MatchedExplicitHost() || resExpl.Layer().Port().OrElse(0) != 2222 {
		t.Fatalf("显式 Host app-* + Match host 应置位 MatchedExplicitHost 且应用 Port=2222: explicit=%v port=%d",
			resExpl.MatchedExplicitHost(), resExpl.Layer().Port().OrElse(0))
	}

	// 场景 2：顶层 HostName + 否定模式 Match host + 外部 endpoint 覆盖均不得误置。
	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "config")
	writeTestFile(t, cfg2, `
HostName 10.0.0.99

Match host 10.0.0.*,!10.0.0.5
  Port 2233
`)
	src2 := newTestSource(t, cfg2, pathalg.SymlinkReject, 0)
	for _, raw := range []string{"evil-host", "10.0.0.5"} {
		orig, _ := option.ParseOriginalHost(raw)
		r, rErr := src2.ResolveTier4Match(ctx, orig, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{})
		if rErr != nil {
			t.Fatalf("ResolveTier4Match(%q): %v", raw, rErr)
		}
		if r.MatchedExplicitHost() {
			t.Fatalf("顶层 HostName / 被否定目标 %q 不得误置 MatchedExplicitHost", raw)
		}
	}

	// 场景 3：外部 endpoint 覆盖时，仅 target 直接匹配 Match host 才置位。
	dir3 := t.TempDir()
	cfg3 := filepath.Join(dir3, "config")
	writeTestFile(t, cfg3, `
Match host 10.0.0.1
  Port 2244
`)
	src3 := newTestSource(t, cfg3, pathalg.SymlinkReject, 0)
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	unmatchedOrig, _ := option.ParseOriginalHost("ad-hoc-alias")
	rExt, err := src3.ResolveTier4Match(ctx, unmatchedOrig, algebraic.Some(ep), ports.Tier4ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTier4Match(ext endpoint): %v", err)
	}
	if rExt.MatchedExplicitHost() {
		t.Fatal("外部 endpoint 不得令未直接匹配的 target 误置 MatchedExplicitHost")
	}
	directOrig, _ := option.ParseOriginalHost("10.0.0.1")
	rDirect, err := src3.ResolveTier4Match(ctx, directOrig, algebraic.Some(ep), ports.Tier4ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTier4Match(direct ip): %v", err)
	}
	if !rDirect.MatchedExplicitHost() {
		t.Fatal("target 直接匹配 Match host 10.0.0.1 时应置位 MatchedExplicitHost")
	}
}

// TestResolveTier4Match_MixedWildcardAndLiteralHostLine 验证同一 Host 行混排通配符与字面量别名时，
// 完整扫描全部正向模式而不因先命中通配符提前短路（如 "Host prod-* prod-1" 正确置位 MatchedLiteralAlias）。
func TestResolveTier4Match_MixedWildcardAndLiteralHostLine(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, cfgPath, `
Host prod-* prod-1
  Port 2211

Host * exact-box
  Port 2212
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	ctx := context.Background()
	cases := []struct {
		target      string
		wantExpl    bool
		wantLiteral bool
		wantPat     string
	}{
		{"prod-1", true, true, "prod-1"},
		{"prod-2", true, false, "prod-*"},
		{"exact-box", true, true, "exact-box"},
		{"other-box", false, false, ""},
	}
	for _, tc := range cases {
		orig, _ := option.ParseOriginalHost(tc.target)
		res, err := src.ResolveTier4Match(ctx, orig, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{})
		if err != nil {
			t.Fatalf("ResolveTier4Match(%q): %v", tc.target, err)
		}
		if res.MatchedExplicitHost() != tc.wantExpl || res.MatchedLiteralAlias() != tc.wantLiteral || res.MatchedPattern() != tc.wantPat {
			t.Fatalf("ResolveTier4Match(%q): got explicit=%v literal=%v pat=%q, want explicit=%v literal=%v pat=%q",
				tc.target, res.MatchedExplicitHost(), res.MatchedLiteralAlias(), res.MatchedPattern(),
				tc.wantExpl, tc.wantLiteral, tc.wantPat)
		}
	}
}
