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
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"go.uber.org/goleak"
)

// TestSSHG_DifferentialExtended27Directives 全量扩展 ssh -G 差分预言机，
// 逐项核验 M1/M2 新增的全部 27 项 OpenSSH 指令解析与单 t4 自上而下折叠语义：
//   - 传输/网络（2）：AddressFamily、TCPKeepAlive
//   - 主机信任/DNS（3）：GlobalKnownHostsFile、HashKnownHosts、VerifyHostKeyDNS
//   - 认证控制（5）：IdentityAgent、PubkeyAuthentication、PasswordAuthentication、
//     KbdInteractiveAuthentication（含 ChallengeResponseAuthentication 别名）、PreferredAuthentications
//   - 转发/隧道（10）：LocalForward、RemoteForward、DynamicForward、GatewayPorts、
//     ExitOnForwardFailure、ClearAllForwardings、StreamLocalBindUnlink、StreamLocalBindMask、Tunnel、TunnelDevice
//   - 会话/终端（7）：RequestTTY、SetEnv、RemoteCommand、EscapeChar、SessionType、StdinNull、ForkAfterAuthentication
func TestSSHG_DifferentialExtended27Directives(t *testing.T) {
	defer goleak.VerifyNone(t)
	sshBin := requireRealOpenSSHClient(t)

	t.Run("All27DirectivesAndMultiBlockIncludeFolding", func(t *testing.T) {
		verifyDiffAll27Directives(t, sshBin)
	})
	t.Run("ClearAllForwardingsAndCLIOverride", func(t *testing.T) {
		verifyDiffClearAllForwardings(t, sshBin)
	})
	t.Run("SetEnvFirstWinsAndIdentityAgentAndVariants", func(t *testing.T) {
		verifyDiffSetEnvAndVariants(t, sshBin)
	})
	t.Run("MatchFinalForwardsAndSetEnvPrecedence", func(t *testing.T) {
		verifyDiffMatchFinalExtended(t, sshBin)
	})
	t.Run("UnmatchedInvalidExtendedDirectivesFailAtParseTime", func(t *testing.T) {
		verifyDiffUnmatchedInvalidExtended(t, sshBin)
	})
}

func verifyDiffAll27Directives(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	incPath := filepath.Join(dir, "10-ext.conf")
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, incPath, `
Host full-27
  HostName 192.0.2.50
  AddressFamily inet6
  TCPKeepAlive no
  GlobalKnownHostsFile /etc/ssh/gkh1 /etc/ssh/gkh2
  HashKnownHosts yes
  VerifyHostKeyDNS ask
  IdentityAgent ~/.ssh/agent.sock
  PubkeyAuthentication no
  PasswordAuthentication no
  ChallengeResponseAuthentication no
  PreferredAuthentications publickey,keyboard-interactive,password
  LocalForward 8080 127.0.0.1:80
  LocalForward 127.0.0.1:8081 [2001:db8::1]:443
  LocalForward /tmp/xops-a.sock /tmp/xops-b.sock
  RemoteForward 9000 127.0.0.1:9000
  RemoteForward 127.0.0.1:1080
  DynamicForward *:1080
  DynamicForward 127.0.0.1:1081
  GatewayPorts yes
  ExitOnForwardFailure yes
  ClearAllForwardings no
  StreamLocalBindUnlink yes
  StreamLocalBindMask 0077
  Tunnel point-to-point
  TunnelDevice 1:2
  RequestTTY force
  SetEnv FOO=1 BAR="hello world"
  RemoteCommand tmux attach -t %h # keep-hash
  EscapeChar ^a
  SessionType subsystem
  StdinNull yes
  ForkAfterAuthentication yes
`)
	writeTestFile(t, cfgPath, "Include \""+filepath.ToSlash(incPath)+"\"\n"+`
Host full-*
  LocalForward 8080 127.0.0.1:80
  LocalForward 8082 127.0.0.1:82
  RemoteForward 0 127.0.0.1:8088
  RemoteForward /tmp/xops-r.sock
  DynamicForward 1082
  KbdInteractiveAuthentication yes
  SetEnv FOO=9 BAZ=3

Host *
  AddressFamily inet
  TCPKeepAlive yes
  GlobalKnownHostsFile /etc/ssh/gkh_ignored
  ClearAllForwardings yes
  EscapeChar ~
`)
	cfgDump := runSSHGDump(t, sshBin, cfgPath, "full-27")
	eff := resolveDiffPolicy(t, cfgPath, "full-27")

	verifyDiffTransportTrustAuth(t, eff, cfgDump)
	verifyDiffForwardAndTunnel(t, eff, cfgDump)
	verifyDiffSessionAndTerminal(t, eff, cfgDump)
}

func resolveDiffPolicy(t *testing.T, cfgPath, alias string) option.EffectivePolicy {
	t.Helper()
	return resolveDiffPolicyWithT1(t, cfgPath, alias, option.UnsetOptionLayer())
}

func resolveDiffPolicyWithT1(t *testing.T, cfgPath, alias string, t1 option.OptionLayer) option.EffectivePolicy {
	t.Helper()
	target := mustOrigHost(t, alias)
	layer, err := newDiffSource(t, cfgPath).ResolveTier4(context.Background(), target, algebraic.None[netaddr.Endpoint]())
	if err != nil {
		t.Fatalf("ResolveTier4(%s) 失败: %v", alias, err)
	}
	eff, err := option.ResolveEffectivePolicyWithOriginalHost(
		option.OriginOpenSSHVirtual, target, netaddr.DefaultSSHPort,
		t1, option.UnsetOptionLayer(), option.UnsetOptionLayer(), layer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost(%s) 失败: %v", alias, err)
	}
	return eff
}

func verifyDiffTransportTrustAuth(t *testing.T, eff option.EffectivePolicy, dump sshGDump) {
	t.Helper()
	if eff.AddressFamily().String() != dump.single["addressfamily"] {
		t.Fatalf("addressfamily = %q, ssh -G = %q", eff.AddressFamily(), dump.single["addressfamily"])
	}
	if eff.TCPKeepAlive() != parseSSHGBool(t, "tcpkeepalive", dump.single["tcpkeepalive"]) {
		t.Fatalf("tcpkeepalive = %v, ssh -G = %q", eff.TCPKeepAlive(), dump.single["tcpkeepalive"])
	}
	if gotGKH, wantGKH := eff.GlobalKnownHostsFiles().RawItems(), strings.Fields(dump.single["globalknownhostsfile"]); !slices.Equal(gotGKH, wantGKH) {
		t.Fatalf("globalknownhostsfile = %v, ssh -G = %v", gotGKH, wantGKH)
	}
	if eff.HashKnownHosts() != parseSSHGBool(t, "hashknownhosts", dump.single["hashknownhosts"]) {
		t.Fatalf("hashknownhosts = %v, ssh -G = %q", eff.HashKnownHosts(), dump.single["hashknownhosts"])
	}
	if gotDNS, err := option.ParseVerifyHostKeyDNS(dump.single["verifyhostkeydns"]); err != nil || eff.VerifyHostKeyDNS() != gotDNS {
		t.Fatalf("verifyhostkeydns = %v, ssh -G = %q (err=%v)", eff.VerifyHostKeyDNS(), dump.single["verifyhostkeydns"], err)
	}
	verifyDiffIdentityAgent(t, eff, dump.single["identityagent"])
	if eff.PubkeyAuthentication() != parseSSHGBool(t, "pubkeyauthentication", dump.single["pubkeyauthentication"]) {
		t.Fatalf("pubkeyauthentication = %v, ssh -G = %q", eff.PubkeyAuthentication(), dump.single["pubkeyauthentication"])
	}
	if eff.PasswordAuthentication() != parseSSHGBool(t, "passwordauthentication", dump.single["passwordauthentication"]) {
		t.Fatalf("passwordauthentication = %v, ssh -G = %q", eff.PasswordAuthentication(), dump.single["passwordauthentication"])
	}
	if eff.KbdInteractiveAuthentication() != parseSSHGBool(t, "kbdinteractiveauthentication", dump.single["kbdinteractiveauthentication"]) {
		t.Fatalf("kbdinteractiveauthentication = %v, ssh -G = %q", eff.KbdInteractiveAuthentication(), dump.single["kbdinteractiveauthentication"])
	}
	pa, hasPA := eff.PreferredAuthentications().Get()
	if !hasPA || pa.String() != dump.single["preferredauthentications"] {
		t.Fatalf("preferredauthentications = (%q,%v), ssh -G = %q", pa.String(), hasPA, dump.single["preferredauthentications"])
	}
}

func verifyDiffIdentityAgent(t *testing.T, eff option.EffectivePolicy, sshGVal string) {
	t.Helper()
	ag, hasAG := eff.IdentityAgent().Get()
	if !hasAG {
		t.Fatalf("identityagent 期望已设置，ssh -G = %q", sshGVal)
	}
	got := ag.String()
	if rest, ok := strings.CutPrefix(got, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			got = filepath.ToSlash(filepath.Join(home, rest))
		}
	}
	if filepath.ToSlash(got) != filepath.ToSlash(sshGVal) {
		t.Fatalf("identityagent = %q (expanded=%q), ssh -G = %q", ag.String(), got, sshGVal)
	}
}

func verifyDiffForwardAndTunnel(t *testing.T, eff option.EffectivePolicy, dump sshGDump) {
	t.Helper()
	wantLF := parseSSHGForwardSpecs(t, dump.multi["localforward"], false)
	if gotLF := eff.LocalForwards().Items(); !slices.EqualFunc(gotLF, wantLF, option.ForwardSpec.Equal) {
		t.Fatalf("localforward 差分失配:\n got=%v\nwant=%v\nraw=%v", gotLF, wantLF, dump.multi["localforward"])
	}
	wantRF := parseSSHGForwardSpecs(t, dump.multi["remoteforward"], true)
	if gotRF := eff.RemoteForwards().Items(); !slices.EqualFunc(gotRF, wantRF, option.ForwardSpec.Equal) {
		t.Fatalf("remoteforward 差分失配:\n got=%v\nwant=%v\nraw=%v", gotRF, wantRF, dump.multi["remoteforward"])
	}
	wantDF := parseSSHGDynamicForwards(t, dump.multi["dynamicforward"], wantLF)
	if gotDF := eff.DynamicForwards().Items(); !slices.EqualFunc(gotDF, wantDF, option.ForwardEndpoint.Equal) {
		t.Fatalf("dynamicforward 差分失配:\n got=%v\nwant=%v\nraw=%v", gotDF, wantDF, dump.multi["dynamicforward"])
	}
	if gotGP, err := option.ParseGatewayPorts(dump.single["gatewayports"]); err != nil || eff.GatewayPorts() != gotGP {
		t.Fatalf("gatewayports = %v, ssh -G = %q (err=%v)", eff.GatewayPorts(), dump.single["gatewayports"], err)
	}
	if eff.ExitOnForwardFailure() != parseSSHGBool(t, "exitonforwardfailure", dump.single["exitonforwardfailure"]) {
		t.Fatalf("exitonforwardfailure = %v, ssh -G = %q", eff.ExitOnForwardFailure(), dump.single["exitonforwardfailure"])
	}
	if eff.ClearAllForwardings() != parseSSHGBool(t, "clearallforwardings", dump.single["clearallforwardings"]) {
		t.Fatalf("clearallforwardings = %v, ssh -G = %q", eff.ClearAllForwardings(), dump.single["clearallforwardings"])
	}
	if eff.StreamLocalBindUnlink() != parseSSHGBool(t, "streamlocalbindunlink", dump.single["streamlocalbindunlink"]) {
		t.Fatalf("streamlocalbindunlink = %v, ssh -G = %q", eff.StreamLocalBindUnlink(), dump.single["streamlocalbindunlink"])
	}
	wantMask, err := option.ParseStreamLocalBindMask(dump.single["streamlocalbindmask"])
	if err != nil || !eff.StreamLocalBindMask().Equal(wantMask) {
		t.Fatalf("streamlocalbindmask = %v, ssh -G = %q (err=%v)", eff.StreamLocalBindMask(), dump.single["streamlocalbindmask"], err)
	}
	wantTun, err := option.ParseTunnelMode(dump.single["tunnel"])
	if err != nil || eff.Tunnel() != wantTun {
		t.Fatalf("tunnel = %v, ssh -G = %q (err=%v)", eff.Tunnel(), dump.single["tunnel"], err)
	}
	wantTDev, err := option.ParseTunnelDevice(dump.single["tunneldevice"])
	if err != nil || !eff.TunnelDevice().Equal(wantTDev) {
		t.Fatalf("tunneldevice = %v, ssh -G = %q (err=%v)", eff.TunnelDevice(), dump.single["tunneldevice"], err)
	}
}

func verifyDiffSessionAndTerminal(t *testing.T, eff option.EffectivePolicy, dump sshGDump) {
	t.Helper()
	if gotTTY, err := option.ParseRequestTTYMode(dump.single["requesttty"]); err != nil || eff.RequestTTY() != gotTTY {
		t.Fatalf("requesttty = %v, ssh -G = %q (err=%v)", eff.RequestTTY(), dump.single["requesttty"], err)
	}
	wantSetEnv := parseSSHGSetEnv(t, dump.multi["setenv"])
	if gotMap := eff.SetEnv().Map(); !equalStringMap(gotMap, wantSetEnv) {
		t.Fatalf("setenv 差分失配: got=%v want=%v (raw=%v)", gotMap, wantSetEnv, dump.multi["setenv"])
	}
	rc, hasRC := eff.RemoteCommand().Get()
	if !hasRC {
		t.Fatalf("remotecommand 期望已设置，ssh -G = %q", dump.single["remotecommand"])
	}
	expandedRC, err := option.ExpandTokens(rc.String(), option.TokenContext{
		TargetHost:   eff.Endpoint().Host().String(),
		OriginalHost: eff.OriginalHost().String(),
		Port:         eff.Endpoint().Port(),
	})
	if err != nil || expandedRC != dump.single["remotecommand"] {
		t.Fatalf("remotecommand = %q (expanded=%q, err=%v), ssh -G = %q", rc.String(), expandedRC, err, dump.single["remotecommand"])
	}
	wantEsc := parseSSHGEscapeChar(t, dump.single["escapechar"])
	if !eff.EscapeChar().Equal(wantEsc) {
		t.Fatalf("escapechar = %v, ssh -G = %q", eff.EscapeChar(), dump.single["escapechar"])
	}
	if gotST, err := option.ParseSessionTypeMode(dump.single["sessiontype"]); err != nil || eff.SessionType() != gotST {
		t.Fatalf("sessiontype = %v, ssh -G = %q (err=%v)", eff.SessionType(), dump.single["sessiontype"], err)
	}
	if eff.StdinNull() != parseSSHGBool(t, "stdinnull", dump.single["stdinnull"]) {
		t.Fatalf("stdinnull = %v, ssh -G = %q", eff.StdinNull(), dump.single["stdinnull"])
	}
	if eff.ForkAfterAuthentication() != parseSSHGBool(t, "forkafterauthentication", dump.single["forkafterauthentication"]) {
		t.Fatalf("forkafterauthentication = %v, ssh -G = %q", eff.ForkAfterAuthentication(), dump.single["forkafterauthentication"])
	}
}

func verifyDiffClearAllForwardings(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	cfgPath := filepath.Join(dir, "clear_fwd.conf")
	writeTestFile(t, cfgPath, `
Host clear-after
  HostName 192.0.2.61
  LocalForward 8080 127.0.0.1:80
  RemoteForward 9000 127.0.0.1:9000
  DynamicForward 1080
  ClearAllForwardings yes

Host clear-before
  HostName 192.0.2.62
  ClearAllForwardings yes
  LocalForward 8081 127.0.0.1:81
  RemoteForward 9001 127.0.0.1:9001
  DynamicForward 1081
`)
	for _, alias := range []string{"clear-after", "clear-before"} {
		dump := runSSHGDump(t, sshBin, cfgPath, alias)
		eff := resolveDiffPolicy(t, cfgPath, alias)
		if !eff.ClearAllForwardings() || !parseSSHGBool(t, "clearallforwardings", dump.single["clearallforwardings"]) {
			t.Fatalf("%s ClearAllForwardings 期望 true: eff=%v ssh-G=%q", alias, eff.ClearAllForwardings(), dump.single["clearallforwardings"])
		}
		if !eff.LocalForwards().IsUnset() || !eff.RemoteForwards().IsUnset() || !eff.DynamicForwards().IsUnset() ||
			len(dump.multi["localforward"]) != 0 || len(dump.multi["remoteforward"]) != 0 || len(dump.multi["dynamicforward"]) != 0 {
			t.Fatalf("%s ClearAllForwardings=yes 必须清空全部转发: eff=(%d,%d,%d) ssh-G=(%v,%v,%v)",
				alias, len(eff.LocalForwards().Items()), len(eff.RemoteForwards().Items()), len(eff.DynamicForwards().Items()),
				dump.multi["localforward"], dump.multi["remoteforward"], dump.multi["dynamicforward"])
		}
	}
	// 高优先级 CLI -o ClearAllForwardings=no 覆盖配置中的 ClearAllForwardings yes，保留全部转发。
	out, runErr := runSSHCommandWithFiles(t, sshBin, "-F", cfgPath, "-o", "ClearAllForwardings=no", "-G", "clear-after")
	if runErr != nil {
		t.Fatalf("ssh -o ClearAllForwardings=no -G 失败: %v\n%s", runErr, string(out))
	}
	cliDump := parseSSHGDump(out)
	t1, err := option.ParseOptionLayer("ClearAllForwardings no")
	if err != nil {
		t.Fatal(err)
	}
	effCLI := resolveDiffPolicyWithT1(t, cfgPath, "clear-after", t1)
	wantLF := parseSSHGForwardSpecs(t, cliDump.multi["localforward"], false)
	if effCLI.ClearAllForwardings() || !slices.EqualFunc(effCLI.LocalForwards().Items(), wantLF, option.ForwardSpec.Equal) {
		t.Fatalf("CLI ClearAllForwardings=no 挽救转发失配: eff=%v want=%v", effCLI.LocalForwards().Items(), wantLF)
	}
}

func verifyDiffSetEnvAndVariants(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	cfgPath := filepath.Join(dir, "variants.conf")
	writeTestFile(t, cfgPath, `
Host var-none
  HostName 192.0.2.71
  GlobalKnownHostsFile none
  IdentityAgent none
  RemoteCommand none
  EscapeChar none
  Tunnel ethernet
  TunnelDevice 0
  SetEnv A=1#2 A=9 B="x # y" # inline comment
  SetEnv B=other C=ignored

Host var-sock
  HostName 192.0.2.72
  IdentityAgent SSH_AUTH_SOCK
  EscapeChar "#"
  Tunnel yes

Host var-env
  HostName 192.0.2.73
  IdentityAgent $CUSTOM_AGENT_SOCK
`)
	assertDiffVarNone(t, runSSHGDump(t, sshBin, cfgPath, "var-none"), resolveDiffPolicy(t, cfgPath, "var-none"))
	assertDiffVarSockAndEnv(t,
		runSSHGDump(t, sshBin, cfgPath, "var-sock"), resolveDiffPolicy(t, cfgPath, "var-sock"),
		runSSHGDump(t, sshBin, cfgPath, "var-env"), resolveDiffPolicy(t, cfgPath, "var-env"),
	)
}

func verifyDiffMatchFinalExtended(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	cfgPath := filepath.Join(dir, "final_ext.conf")
	writeTestFile(t, cfgPath, `
Host fin-has-env
  HostName 192.0.2.81
  LocalForward 8080 127.0.0.1:80
  SetEnv PASS1=1

Host fin-no-env
  HostName 192.0.2.82
  RemoteForward 9000 127.0.0.1:9000

Match final all
  LocalForward 8081 127.0.0.1:81
  RemoteForward 9001 127.0.0.1:9001
  DynamicForward 1081
  SetEnv FINAL=yes
`)
	for _, alias := range []string{"fin-has-env", "fin-no-env"} {
		dump := runSSHGDump(t, sshBin, cfgPath, alias)
		eff := resolveDiffPolicy(t, cfgPath, alias)
		wantLF := parseSSHGForwardSpecs(t, dump.multi["localforward"], false)
		wantRF := parseSSHGForwardSpecs(t, dump.multi["remoteforward"], true)
		wantDF := parseSSHGDynamicForwards(t, dump.multi["dynamicforward"], wantLF)
		if !slices.EqualFunc(eff.LocalForwards().Items(), wantLF, option.ForwardSpec.Equal) ||
			!slices.EqualFunc(eff.RemoteForwards().Items(), wantRF, option.ForwardSpec.Equal) ||
			!slices.EqualFunc(eff.DynamicForwards().Items(), wantDF, option.ForwardEndpoint.Equal) ||
			!equalStringMap(eff.SetEnv().Map(), parseSSHGSetEnv(t, dump.multi["setenv"])) {
			t.Fatalf("Match final 扩展折叠失配(%s): lf=%v rf=%v df=%v setenv=%v", alias, eff.LocalForwards().Items(), eff.RemoteForwards().Items(), eff.DynamicForwards().Items(), eff.SetEnv().Map())
		}
	}
}

func verifyDiffUnmatchedInvalidExtended(t *testing.T, sshBin string) {
	t.Helper()
	dir := newPrivateSSHTestDir(t)
	badLines := []string{
		"AddressFamily inet4",
		"StreamLocalBindMask nope",
		"Tunnel bogus",
		"RequestTTY bogus",
		"SessionType bogus",
		"VerifyHostKeyDNS bogus",
		"GatewayPorts bogus",
		"TunnelDevice 1:2:3",
		"SetEnv NOEQ",
	}
	for i, bad := range badLines {
		cfg := filepath.Join(dir, "bad_ext_"+strconv.Itoa(i)+".conf")
		writeTestFile(t, cfg, "Host ok\n  HostName 192.0.2.1\nHost unmatched\n  "+bad+"\n")
		if _, sshErr := runSSHCommandWithFiles(t, sshBin, "-F", cfg, "-G", "ok"); sshErr == nil {
			t.Fatalf("预期 ssh -G 拒绝未命中块中的非法指令 %q", bad)
		}
		if _, err := newDiffSource(t, cfg).ResolveTier4(context.Background(), mustOrigHost(t, "ok"), algebraic.None[netaddr.Endpoint]()); !errors.Is(err, openssh.ErrInvalidConfig) {
			t.Fatalf("未命中块中非法指令 %q 期望 ErrInvalidConfig，实际=%v", bad, err)
		}
	}
}

// TestExtended27DirectivesPureUnitAndStream 不依赖外部 ssh 二进制，
// 验证全部 27 项扩展指令与 5 项 Canonicalize* 指令在 ParseConfigStream 下的解析与折叠稳定性。
func TestExtended27DirectivesPureUnitAndStream(t *testing.T) {
	defer goleak.VerifyNone(t)
	rawCfg := `
CanonicalizeHostname yes
CanonicalDomains corp.local
CanonicalizeFallbackLocal yes
CanonicalizeMaxDots 1
CanonicalizePermittedCNAMEs *.a:*.b

Host stream-27
  HostName 192.0.2.90
  User ops
  AddressFamily inet
  TCPKeepAlive no
  GlobalKnownHostsFile /etc/ssh/gkh
  HashKnownHosts yes
  VerifyHostKeyDNS yes
  IdentityAgent none
  PubkeyAuthentication yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PreferredAuthentications publickey
  LocalForward 8080 127.0.0.1:80
  RemoteForward 9000 127.0.0.1:9000
  DynamicForward 1080
  GatewayPorts clientspecified
  ExitOnForwardFailure yes
  ClearAllForwardings no
  StreamLocalBindUnlink yes
  StreamLocalBindMask 0137
  Tunnel ethernet
  TunnelDevice 2:3
  RequestTTY yes
  SetEnv APP=demo
  RemoteCommand env # comment-kept
  EscapeChar ^b
  SessionType none
  StdinNull yes
  ForkAfterAuthentication yes
`
	res, err := openssh.ParseConfigStream("ext27.conf", []byte(rawCfg), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil || len(res.Hosts) != 1 {
		t.Fatalf("ParseConfigStream(ext27) 失败: hosts=%d err=%v", len(res.Hosts), err)
	}
	l := res.Hosts[0].Layer()
	mask, maskOK := l.StreamLocalBindMask().Get()
	td, tdOK := l.TunnelDevice().Get()
	if l.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet ||
		l.GatewayPorts().OrElse(option.GatewayPortsUnset) != option.GatewayPortsClientSpecified ||
		!maskOK || mask.Value() != 0o137 ||
		l.Tunnel().OrElse(option.TunnelUnset) != option.TunnelEthernet ||
		!tdOK || td.String() != "2:3" ||
		l.SessionType().OrElse(option.SessionTypeUnset) != option.SessionTypeNone ||
		!l.ForkAfterAuthentication().OrElse(false) {
		t.Fatalf("ParseConfigStream 扩展 27 项字段失配: %+v", l)
	}
	if l.CanonicalizeHostname().OrElse(option.CanonicalizeUnset) != option.CanonicalizeYes ||
		!slices.Equal(l.CanonicalDomains().Items(), []string{"corp.local"}) ||
		!l.CanonicalizeFallbackLocal().OrElse(false) ||
		l.CanonicalizeMaxDots().OrElse(-1) != 1 ||
		!slices.Equal(l.CanonicalizePermittedCNAMEs().RawItems(), []string{"*.a:*.b"}) {
		t.Fatalf("ParseConfigStream 5 项 Canonicalize* 字段失配: mode=%v domains=%v fb=%v dots=%v cnames=%v",
			l.CanonicalizeHostname(), l.CanonicalDomains(), l.CanonicalizeFallbackLocal(), l.CanonicalizeMaxDots(), l.CanonicalizePermittedCNAMEs())
	}
	if _, err := openssh.ParseConfigStream("bad-pref.conf", []byte("Host ok\n  PreferredAuthentications bogus\n"), algebraic.None[ports.LocalIdentityInfo]()); !errors.Is(err, openssh.ErrInvalidConfig) {
		t.Fatalf("非法 PreferredAuthentications 期望 ErrInvalidConfig, 实际=%v", err)
	}
}
