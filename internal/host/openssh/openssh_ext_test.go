package openssh_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.uber.org/goleak"
)

func mustSourcePath(t *testing.T, raw string) pathalg.LocalSourcePath {
	t.Helper()
	p, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		t.Fatalf("ParseLocalSourcePath(%q) 失败: %v", raw, err)
	}
	return p
}

func mustOrigHost(t *testing.T, raw string) option.OriginalHostSpec {
	t.Helper()
	h, err := option.ParseOriginalHost(raw)
	if err != nil {
		t.Fatalf("ParseOriginalHost(%q) 失败: %v", raw, err)
	}
	return h
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll(%q) 失败: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) 失败: %v", path, err)
	}
}

func mustLocalID(t *testing.T, homeDir string) ports.LocalIdentityInfo {
	t.Helper()
	idInfo, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "devbox.local",
		LocalUser: "tester",
		LocalUID:  "1000",
		HomeDir:   filepath.ToSlash(homeDir),
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo 失败: %v", err)
	}
	return idInfo
}

func parseTestFile(t *testing.T, cfgPath string, follow bool) openssh.ParsedStreamResult {
	t.Helper()
	res, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path:           mustSourcePath(t, cfgPath),
		LocalIdentity:  algebraic.Some(mustLocalID(t, filepath.Dir(cfgPath))),
		ReadFS:         osfs.NewOperatorReadFS(),
		ScopedFS:       osfs.NewScopedRootFS(),
		SymlinkPolicy:  pathalg.SymlinkReject,
		FollowIncludes: follow,
	})
	if err != nil {
		t.Fatalf("ParseConfigFile(%q, follow=%v) 失败: %v", cfgPath, follow, err)
	}
	return res
}

func mustFindParsedHost(t *testing.T, hosts []openssh.ParsedHost, alias string) openssh.ParsedHost {
	t.Helper()
	for _, h := range hosts {
		if h.Alias() == alias {
			return h
		}
	}
	t.Fatalf("未找到具体主机别名 %q（已解析 %d 条）", alias, len(hosts))
	var zero openssh.ParsedHost
	return zero
}

// TestParsedHostZeroValueAndImmutability 验证 ParsedHost 零值失败关闭语义、防御性切片拷贝及值相等性。
func TestParsedHostZeroValueAndImmutability(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zero openssh.ParsedHost
	if zero.IsValid() || !zero.IsZero() || zero.Alias() != "" || zero.HostPatterns() != nil ||
		zero.OriginFile() != "" || zero.Line() != 0 || zero.Endpoint().IsSome() ||
		zero.User().IsSome() || !zero.Layer().IsUnset() || zero.Equal(zero) {
		t.Fatalf("零值 ParsedHost 必须全面失败关闭: valid=%v zero=%v alias=%q line=%d",
			zero.IsValid(), zero.IsZero(), zero.Alias(), zero.Line())
	}
	if _, isUnset := zero.Proxy().(*option.ProxyUnset); !isUnset {
		t.Fatalf("零值 ParsedHost.Proxy() 应返回 *option.ProxyUnset，实际=%T", zero.Proxy())
	}

	res, err := openssh.ParseConfigStream("hosts.conf", []byte(
		"\nHost web-01 web-02 web-* !web-canary\n  HostName %h.prod.internal\n  User deploy\n  Port 2222\n",
	), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil || len(res.Hosts) != 2 {
		t.Fatalf("ParseConfigStream 失败: hosts=%d err=%v", len(res.Hosts), err)
	}
	h := res.Hosts[0]
	if !h.IsValid() || h.IsZero() || h.Alias() != "web-01" || h.OriginFile() != "hosts.conf" || h.Line() != 2 {
		t.Fatalf("ParsedHost 元数据失配: alias=%q file=%q line=%d", h.Alias(), h.OriginFile(), h.Line())
	}
	pats := h.HostPatterns()
	if !slices.Equal(pats, []string{"web-01", "web-02", "web-*", "!web-canary"}) {
		t.Fatalf("HostPatterns = %v", pats)
	}
	// 修改返回副本不得污染原不可变 ParsedHost。
	pats[0] = "tampered"
	if got := h.HostPatterns(); got[0] != "web-01" {
		t.Fatalf("HostPatterns 未返回防御性副本: %v", got)
	}
	if !h.Equal(h) || h.Equal(res.Hosts[1]) || h.Equal(zero) {
		t.Fatalf("ParsedHost.Equal 语义异常")
	}
}

// TestDiagnosticsAll5CanonicalizeAndMatchFailClosed 验证全部 5 项废弃 Canonicalize* 指令、Match canonical / exec、
// ForwardAgent 四态解析、Match user/localuser 与 IPv6 匹配对称性及双语渲染等价。
func TestDiagnosticsAll5CanonicalizeAndMatchFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)

	raw := `
CanonicalizeHostname always
canonicaldomains corp.example dev.example
CanonicalizeMaxDots=2
CanonicalizeFallbackLocal no # inline comment
CanonicalizePermittedCNAMEs *.a.example:*.b.example
Match canonical exec "echo blocked"
  User evil
Match !canonical all
  ServerAliveInterval 25
Match !exec "echo pwn"
  Port 9999
Match !boguscrit foo
  Port 9998

Host web-01
  HostName 192.0.2.11
  User webops
  ForwardAgent $CUSTOM_AGENT_SOCK
  SendEnv LANG LC_* LC_TIME CUSTOM_A
  IdentityFile ~/.ssh/id_first

Match host 192.0.2.* user webops
  SendEnv -LC_TIME CUSTOM_B
  IdentityFile ~/.ssh/id_second
  IdentityFile none

Host [2001:0db8::1]
  ConnectTimeout 33

Host 2001:0db8::1
  User v6user

Match originalhost *,!2001:0db8::1
  ForwardAgent yes

Match host 2001:0DB8::1
  ConnectTimeout 12

Host *
  SendEnv -CUSTOM_A EXTRA_OK
  IdentityFile ~/.ssh/id_ignored_after_none
  Port 2200
`
	res, err := openssh.ParseConfigStream("legacy.conf", []byte(raw), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil {
		t.Fatalf("含 5 项 Canonicalize* 的配置不得中断导入: %v", err)
	}
	assertFiveCanonicalizeAndMatchDiags(t, enLoc, zhLoc, res.Diagnostics)

	hWeb := mustFindParsedHost(t, res.Hosts, "web-01")
	fa, hasFA := hWeb.Layer().ForwardAgentSpec().Get()
	if !hasFA || !fa.IsCustomPath() || fa.EnvVarName() != "CUSTOM_AGENT_SOCK" || hWeb.Layer().Port().OrElse(0) != 2200 {
		t.Fatalf("web-01 折叠失配: fa=(%v,%v) port=%v", fa, hasFA, hWeb.Layer().Port())
	}
	if gotEnv := hWeb.Layer().SendEnv().Patterns(); !slices.Equal(gotEnv, []string{"LANG", "LC_*", "CUSTOM_B", "EXTRA_OK"}) {
		t.Fatalf("web-01 SendEnv = %v", gotEnv)
	}
	if gotIDs := hWeb.Layer().IdentityFiles().RawItems(); !slices.Equal(gotIDs, []string{"~/.ssh/id_first", "~/.ssh/id_second"}) || !hWeb.Layer().IdentityFiles().Terminated() {
		t.Fatalf("web-01 IdentityFiles = (%v, terminated=%v)", gotIDs, hWeb.Layer().IdentityFiles().Terminated())
	}
	if hWeb.Layer().ServerAliveInterval().OrElse(algebraic.ZeroDuration()).Std().Seconds() != 25 {
		t.Fatalf("Match !canonical all 在离线模式应生效: sai=%v", hWeb.Layer().ServerAliveInterval())
	}

	hV6 := mustFindParsedHost(t, res.Hosts, "2001:db8::1")
	if faV6, ok := hV6.Layer().ForwardAgentSpec().Get(); ok && faV6.IsEnabled() {
		t.Fatalf("Match originalhost *,!2001:0db8::1 必须排除 2001:db8::1: %+v", faV6)
	}
	if got := hV6.Layer().ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std().Seconds(); got != 12 {
		t.Fatalf("Match host 2001:0DB8::1 应命中 ConnectTimeout=12（不被 Host [2001:0db8::1] 误匹配 33），实际=%v", got)
	}
}

func assertFiveCanonicalizeAndMatchDiags(t *testing.T, enLoc, zhLoc *i18n.Localizer, diags []openssh.StreamDiagnostic) {
	t.Helper()
	wantCanon := []struct {
		line int
		name string
	}{
		{2, "CanonicalizeHostname"},
		{3, "CanonicalDomains"},
		{4, "CanonicalizeMaxDots"},
		{5, "CanonicalizeFallbackLocal"},
		{6, "CanonicalizePermittedCNAMEs"},
	}
	if len(diags) != 8 {
		t.Fatalf("诊断条数 = %d, 期望 8（5 项 Canonicalize* + canonical + 2x exec）: %+v", len(diags), diags)
	}
	for i, w := range wantCanon {
		d := diags[i]
		if d.Code != "canonicalize_option_ignored" || d.File != "legacy.conf" || d.Line != w.line || d.Subject != w.name {
			t.Fatalf("Canonicalize* 诊断[%d] 失配: %+v", i, d)
		}
		lineStr := strconv.Itoa(w.line)
		assertStreamDiagnosticMatch(t, enLoc, zhLoc, d,
			"line "+lineStr+": OpenSSH option "+w.name+" ignored during import (configure top-level dns instead)",
			"第 "+lineStr+" 行：导入已忽略 OpenSSH 选项 "+w.name+"（请改用顶层 dns 配置）")
	}
	// Match canonical exec 同一行应同时发射 match_canonical_ignored 与 match_exec_ignored。
	if diags[5].Code != "match_canonical_ignored" || diags[6].Code != "match_exec_ignored" || diags[7].Code != "match_exec_ignored" {
		t.Fatalf("Match 诊断序列失配: %+v", diags[5:])
	}
}

// TestMatchSyntaxValidationInlineCommentsAndBilingualErrors 验证畸形 Match 语法、行内 # 注释、
// 缺少参数值的 Canonicalize* 指令、流式诊断及核心错误双语渲染等价。
func TestMatchSyntaxValidationInlineCommentsAndBilingualErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	badConfigs := []string{
		"Match all user nobody\n  Port 2222\n",
		"Match all exec \"echo pwn\"\n  Port 2222\n",
		"Match user ops all\n  Port 2222\n",
		"Match !all\n  Port 2222\n",
		"Match all=1\n  Port 2222\n",
		"Match canonical\n  Port 2222\n",
		"Match !canonical\n  Port 2222\n",
		"Match !canonical=1 all\n  Port 2222\n",
		"Match canonical !canonical all\n  Port 2222\n",
		"Match !canonical !canonical all\n  Port 2222\n",
		"Match host foo !canonical\n  Port 2222\n",
		"Match final\n  Port 2222\n",
		"Match !final all\n  Port 2222\n",
		"Match final=1 all\n  Port 2222\n",
		"Match host foo final\n  Port 2222\n",
		"Match canonical final all\n  Port 2222\n",
		"Match !canonical final all\n  Port 2222\n",
		"Match host\n  Port 2222\n",
		"Match user=\n  Port 2222\n",
		"Host ok\n  ForwardAgent none\n",
		"Host ok\n  ForwardAgent $1BAD\n",
		"CanonicalizeHostname # missing value\n",
	}
	for _, cfg := range badConfigs {
		if _, err := openssh.ParseConfigStream("bad.conf", []byte(cfg), algebraic.None[ports.LocalIdentityInfo]()); !errors.Is(err, openssh.ErrInvalidConfig) {
			t.Fatalf("畸形配置 %q 返回 %v, 期望 ErrInvalidConfig", cfg, err)
		}
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "inline.conf")
	writeTestFile(t, filepath.Join(dir, "sub.conf"), "Host sub-node # comment !sub-node\n  Port 2211 # sub port\n")
	writeTestFile(t, cfgPath, "Include sub.conf # include comment\nHost web-01 # phantom-host !web-01\n  Port 2233 # sshd port\n  User alice#bob\n  ProxyCommand ssh -W %h:%p gw # keep-in-cmd\n")
	res := parseTestFile(t, cfgPath, true)
	var names []string
	for _, h := range res.Hosts {
		names = append(names, h.Alias())
	}
	if !slices.Equal(names, []string{"sub-node", "web-01"}) {
		t.Fatalf("行内注释后主机列表 = %v, 期望 [sub-node web-01]", names)
	}
	web := mustFindParsedHost(t, res.Hosts, "web-01")
	pc, ok := web.Proxy().(*option.ProxyCommandSpec)
	webUser, hasUser := web.User().Get()
	if web.Layer().Port().OrElse(0) != 2233 || !hasUser || webUser.String() != "alice#bob" ||
		!ok || pc.Command().String() != "ssh -W %h:%p gw # keep-in-cmd" {
		t.Fatalf("web-01 行内注释与 ProxyCommand 解析失配: port=%v user=%v proxy=%v", web.Layer().Port(), web.User(), web.Proxy())
	}

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	_, lineErr := openssh.ParseConfigStream("bad.conf", []byte("BrokenKeywordWithoutValue\n"), algebraic.None[ports.LocalIdentityInfo]())
	assertBilingualErrorMatch(t, enLoc, zhLoc, lineErr, openssh.ErrInvalidConfig,
		"openssh: invalid configuration at bad.conf:1", "OpenSSH 配置文件 bad.conf 第 1 行配置无效")

	streamRes, err := openssh.ParseConfigStream("stream.conf", []byte(
		"Include conf.d/*.conf extra.conf\nMatch canonical all\n  Port 2201\nMatch exec \"echo noop\"\n  Port 2202\nHost web\n  HostName 192.0.2.1\n",
	), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil || len(streamRes.Diagnostics) != 3 {
		t.Fatalf("ParseConfigStream 诊断异常: err=%v diags=%+v", err, streamRes.Diagnostics)
	}
	assertStreamDiagnosticMatch(t, enLoc, zhLoc, streamRes.Diagnostics[0],
		`line 1: Include "conf.d/*.conf extra.conf" skipped in stream-only import (local files are not expanded)`,
		`第 1 行：纯流式导入已跳过 Include "conf.d/*.conf extra.conf"（不展开本地文件）`)
	assertStreamDiagnosticMatch(t, enLoc, zhLoc, streamRes.Diagnostics[1],
		"line 2: Match canonical block ignored (fail-closed by security policy)",
		"第 2 行：已忽略 Match canonical 代码块（按安全策略失败关闭）")
	assertStreamDiagnosticMatch(t, enLoc, zhLoc, streamRes.Diagnostics[2],
		"line 4: Match exec block ignored (fail-closed; external commands are never executed)",
		"第 4 行：已忽略 Match exec 代码块（失败关闭；绝不执行外部命令）")
}

func assertBilingualErrorMatch(t *testing.T, enLoc, zhLoc *i18n.Localizer, err, sentinel error, wantEn, wantZh string) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误链缺失哨兵 %v，实际=%v", sentinel, err)
	}
	if enText := enLoc.RenderError(err); enText != err.Error() || !strings.Contains(enText, wantEn) {
		t.Fatalf("EN 渲染异常: en=%q raw=%q wantSubstr=%q", enText, err.Error(), wantEn)
	}
	if zhText := zhLoc.RenderError(err); !strings.Contains(zhText, wantZh) || strings.ContainsAny(zhText, "{}") {
		t.Fatalf("ZH 渲染异常: zh=%q wantSubstr=%q", zhText, wantZh)
	}
}

func assertStreamDiagnosticMatch(t *testing.T, enLoc, zhLoc *i18n.Localizer, d openssh.StreamDiagnostic, wantEn, wantZh string) {
	t.Helper()
	if d.Message != wantEn {
		t.Fatalf("诊断 %s 规范英文漂移: got=%q want=%q", d.Code, d.Message, wantEn)
	}
	msg, hasLoc := d.Localized.Get()
	if !hasLoc || !msg.IsValid() || msg.Canonical() != d.Message || enLoc.Render(msg) != d.Message {
		t.Fatalf("诊断 %s Localized 失配: has=%v en=%q msg=%q", d.Code, hasLoc, enLoc.Render(msg), d.Message)
	}
	if gotZh := zhLoc.Render(msg); gotZh != wantZh {
		t.Fatalf("诊断 %s 中文渲染失配: got=%q want=%q", d.Code, gotZh, wantZh)
	}
}
