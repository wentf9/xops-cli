package openssh_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"go.uber.org/goleak"
)

// TestCanonicalize5DirectivesAndForwardAgentSpecParsing 不依赖外部 ssh 二进制，
// 验证 5 项 Canonicalize* 选项（含 MaxDots <= 64 上界与 none 封口）与四态 ForwardAgentSpec 的解析、折叠与失败关闭。
func TestCanonicalize5DirectivesAndForwardAgentSpecParsing(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "canon_fa.conf")
	writeTestFile(t, cfgPath, `
Host canon-full
  HostName 192.0.2.31
  CanonicalizeHostname always
  CanonicalDomains corp.example dev.example
  CanonicalizeMaxDots 64
  CanonicalizeFallbackLocal no
  CanonicalizePermittedCNAMEs *.a.example,*.b.example:*.c.example *.d.example:*.e.example
  ForwardAgent $CUSTOM_AGENT_SOCK

Host canon-none
  HostName 192.0.2.32
  CanonicalizeHostname no
  CanonicalDomains none
  CanonicalizeMaxDots 0
  CanonicalizeFallbackLocal yes
  CanonicalizePermittedCNAMEs none
  ForwardAgent /var/run/corp-agent.sock

Host canon-tilde
  HostName 192.0.2.33
  ForwardAgent ~/ssh-agent.sock

Host *
  CanonicalizeHostname yes
  CanonicalDomains fallback.example
  CanonicalizeMaxDots 3
  CanonicalizePermittedCNAMEs *.x.example:*.y.example
  ForwardAgent no
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	assertCanonFullLayer(t, src)
	assertCanonNoneAndTildeLayer(t, src)
	assertInvalidCanonicalAndForwardAgentRejected(t)
}

func assertCanonFullLayer(t *testing.T, src *openssh.ConfigSource) {
	t.Helper()
	l, err := src.ResolveTier4(context.Background(), mustOrigHost(t, "canon-full"), algebraic.None[netaddr.Endpoint]())
	if err != nil {
		t.Fatalf("ResolveTier4(canon-full) 失败: %v", err)
	}
	fa, hasFA := l.ForwardAgentSpec().Get()
	if l.CanonicalizeHostname().OrElse(option.CanonicalizeUnset) != option.CanonicalizeAlways ||
		!slices.Equal(l.CanonicalDomains().Items(), []string{"corp.example", "dev.example"}) ||
		l.CanonicalizeMaxDots().OrElse(-1) != 64 ||
		l.CanonicalizeFallbackLocal().OrElse(true) ||
		!slices.Equal(l.CanonicalizePermittedCNAMEs().RawItems(), []string{"*.a.example,*.b.example:*.c.example", "*.d.example:*.e.example"}) ||
		!hasFA || !fa.IsCustomPath() || fa.EnvVarName() != "CUSTOM_AGENT_SOCK" {
		t.Fatalf("canon-full 解析失配: mode=%v domains=%v dots=%v fb=%v cnames=%v fa=(%v,%v)",
			l.CanonicalizeHostname(), l.CanonicalDomains(), l.CanonicalizeMaxDots(), l.CanonicalizeFallbackLocal(), l.CanonicalizePermittedCNAMEs(), fa, hasFA)
	}
}

func assertCanonNoneAndTildeLayer(t *testing.T, src *openssh.ConfigSource) {
	t.Helper()
	lNone, err := src.ResolveTier4(context.Background(), mustOrigHost(t, "canon-none"), algebraic.None[netaddr.Endpoint]())
	if err != nil {
		t.Fatalf("ResolveTier4(canon-none) 失败: %v", err)
	}
	faPath, hasPath := lNone.ForwardAgentSpec().Get()
	if lNone.CanonicalizeHostname().OrElse(option.CanonicalizeUnset) != option.CanonicalizeNo ||
		!lNone.CanonicalDomains().IsDisabled() ||
		lNone.CanonicalizeMaxDots().OrElse(-1) != 0 ||
		!lNone.CanonicalizeFallbackLocal().OrElse(false) ||
		!lNone.CanonicalizePermittedCNAMEs().IsDisabled() ||
		!hasPath || !faPath.IsCustomPath() || faPath.Path() != "/var/run/corp-agent.sock" {
		t.Fatalf("canon-none 封口与路径解析失配: mode=%v domains=%v dots=%v fb=%v cnames=%v fa=(%v,%v)",
			lNone.CanonicalizeHostname(), lNone.CanonicalDomains(), lNone.CanonicalizeMaxDots(), lNone.CanonicalizeFallbackLocal(), lNone.CanonicalizePermittedCNAMEs(), faPath, hasPath)
	}

	lTilde, err := src.ResolveTier4(context.Background(), mustOrigHost(t, "canon-tilde"), algebraic.None[netaddr.Endpoint]())
	if err != nil {
		t.Fatalf("ResolveTier4(canon-tilde) 失败: %v", err)
	}
	faTilde, ok := lTilde.ForwardAgentSpec().Get()
	if !ok || !faTilde.IsCustomPath() || faTilde.Path() != "~/ssh-agent.sock" {
		t.Fatalf("canon-tilde ForwardAgent = (%v,%v), 期望 ~/ssh-agent.sock", faTilde, ok)
	}
}

func assertInvalidCanonicalAndForwardAgentRejected(t *testing.T) {
	t.Helper()
	badLines := []string{
		"CanonicalizeHostname bogus",
		"CanonicalizeMaxDots -1",
		"CanonicalizeMaxDots 65",
		"CanonicalizeFallbackLocal maybe",
		"CanonicalDomains bad..dom",
		"CanonicalizePermittedCNAMEs missingcolon",
		"ForwardAgent none",
		"ForwardAgent $1BAD",
	}
	for _, bad := range badLines {
		raw := "Host ok\n  HostName 192.0.2.1\nHost unmatched\n  " + bad + "\n"
		if _, err := openssh.ParseConfigStream("bad.conf", []byte(raw), algebraic.None[ports.LocalIdentityInfo]()); !errors.Is(err, openssh.ErrInvalidConfig) {
			t.Fatalf("未命中块非法指令 %q 期望 ErrInvalidConfig, 实际=%v", bad, err)
		}
	}
}

// TestResolveTier4WithOptionsCanonicalAndNegatedPassSemantics 不依赖外部 ssh 二进制，
// 验证 CanonicalPass=false/true 下 Match canonical、Match !canonical、post_canon=1 + Match final、
// Pass-2 Host <canonical> / HostName 改写、!exec/未知条件失败关闭以及离线流诊断契约。
func TestResolveTier4WithOptionsCanonicalAndNegatedPassSemantics(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertCanonicalPassSwitchSemantics(t)
	assertCanonicalPassHostRewriteAndFailClosed(t)
	assertStreamOfflineCanonicalDiagnostics(t)
}

func assertCanonicalPassSwitchSemantics(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "canon_pass.conf")
	writeTestFile(t, cfgPath, `
Match !canonical all
  User precanon-user
  Port 2201

Match canonical host *.corp.example
  User canon-user
  Port 2244
  BatchMode yes

Match canonical final host *.corp.example
  ServerAliveInterval 77

Match !canonical final host *
  ServerAliveCountMax 9

Host web
  CanonicalizeHostname yes
  CanonicalDomains corp.example
  IdentitiesOnly yes

Host *.corp.example
  ForwardAgent /tmp/corp-agent.sock
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	target := mustOrigHost(t, "web")
	canonEP := mustTestEndpoint(t, "web.corp.example", 22)

	// Pass-1（CanonicalPass=false）：Match !canonical 为真，Match canonical 为假。
	// 当包含 Match final 时触发 Pass 2（OpenSSH post_canon=1 规范：Match !canonical 在 Pass 2 不再生效，
	// 因此 Match !canonical final host * 不匹配，ServerAliveCountMax 为未设置即默认）。
	l1, err := src.ResolveTier4WithOptions(context.Background(), target, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{CanonicalPass: false})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(pass1) 失败: %v", err)
	}
	if u, _ := l1.User().Get(); u.String() != "precanon-user" || l1.Port().OrElse(0) != 2201 ||
		l1.BatchMode().OrElse(false) || l1.ServerAliveInterval().IsSome() ||
		l1.ServerAliveCountMax().IsSome() || l1.ForwardAgentSpec().IsSome() {
		t.Fatalf("Pass-1(CanonicalPass=false) 折叠异常: user=%v port=%v batch=%v sai=%v sacm=%v fa=%v",
			l1.User(), l1.Port(), l1.BatchMode(), l1.ServerAliveInterval(), l1.ServerAliveCountMax(), l1.ForwardAgentSpec())
	}

	// Pass-2（CanonicalPass=true）：Pass 1 先以 allowNotCanon=true 跑并确立 First-Wins（User/Port 保留），
	// Pass 2 再以 canonicalPass=true 执行 Match canonical 与 Match final，且 Match !canonical 在 Pass 2 不生效。
	l2, err := src.ResolveTier4WithOptions(context.Background(), target, algebraic.Some(canonEP), ports.Tier4ResolveOptions{CanonicalPass: true})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(pass2) 失败: %v", err)
	}
	fa2, hasFA2 := l2.ForwardAgentSpec().Get()
	if u, _ := l2.User().Get(); u.String() != "precanon-user" || l2.Port().OrElse(0) != 2201 ||
		!l2.BatchMode().OrElse(false) || !l2.IdentitiesOnly().OrElse(false) ||
		l2.ServerAliveInterval().OrElse(algebraic.ZeroDuration()).Std().Seconds() != 77 ||
		l2.ServerAliveCountMax().IsSome() || !hasFA2 || fa2.Path() != "/tmp/corp-agent.sock" {
		t.Fatalf("Pass-2(CanonicalPass=true) 折叠异常: user=%v port=%v batch=%v idOnly=%v sai=%v sacm=%v fa=(%v,%v)",
			l2.User(), l2.Port(), l2.BatchMode(), l2.IdentitiesOnly(), l2.ServerAliveInterval(), l2.ServerAliveCountMax(), fa2, hasFA2)
	}
}

func assertCanonicalPassHostRewriteAndFailClosed(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "canon_rewrite.conf")
	writeTestFile(t, cfgPath, `
Host app-alias
  CanonicalizeHostname yes
  CanonicalDomains corp.example

Match canonical host app-alias.corp.example
  HostName 10.99.0.1

Match canonical host 10.99.0.1
  Port 2299

Match !canonical !exec "echo pwn"
  User pwn-exec

Match !canonical !boguscrit foo
  User pwn-unknown
`)
	src := newTestSource(t, cfgPath, pathalg.SymlinkReject, 0)
	target := mustOrigHost(t, "app-alias")
	canonEP := mustTestEndpoint(t, "app-alias.corp.example", 22)

	l1, err := src.ResolveTier4WithOptions(context.Background(), target, algebraic.None[netaddr.Endpoint](), ports.Tier4ResolveOptions{CanonicalPass: false})
	if err != nil || l1.User().IsSome() || l1.Port().IsSome() {
		t.Fatalf("!canonical 组合 !exec/未知条件必须失败关闭: user=%v port=%v err=%v", l1.User(), l1.Port(), err)
	}
	l2, err := src.ResolveTier4WithOptions(context.Background(), target, algebraic.Some(canonEP), ports.Tier4ResolveOptions{CanonicalPass: true})
	if err != nil {
		t.Fatalf("ResolveTier4WithOptions(rewrite) 失败: %v", err)
	}
	hn, hasHN := l2.HostName().Get()
	if !hasHN || hn.String() != "10.99.0.1" || l2.Port().OrElse(0) != 2299 || l2.User().IsSome() {
		t.Fatalf("Pass-2 HostName 改写链失配: hn=(%v,%v) port=%v user=%v", hn, hasHN, l2.Port(), l2.User())
	}
}

func assertStreamOfflineCanonicalDiagnostics(t *testing.T) {
	t.Helper()
	res, err := openssh.ParseConfigStream("offline.conf", []byte(`
Match !canonical all
  Port 2201
Match canonical all
  Port 2202
Match !canonical exec "echo nope"
  User pwned
Host web
  HostName 192.0.2.1
`), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil || len(res.Hosts) != 1 {
		t.Fatalf("ParseConfigStream 失败: hosts=%d err=%v", len(res.Hosts), err)
	}
	l := res.Hosts[0].Layer()
	if l.Port().OrElse(0) != 2201 || l.User().IsSome() {
		t.Fatalf("离线流式解析 !canonical 应生效且 canonical/exec 失败关闭: port=%v user=%v", l.Port(), l.User())
	}
	var codes []string
	for _, d := range res.Diagnostics {
		codes = append(codes, d.Code)
	}
	if !slices.Equal(codes, []string{"match_canonical_ignored", "match_exec_ignored"}) {
		t.Fatalf("离线诊断码失配: got=%v want=[match_canonical_ignored match_exec_ignored]", codes)
	}
}

func mustTestEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q) 失败: %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint(%q, %d) 失败: %v", host, port, err)
	}
	return ep
}
