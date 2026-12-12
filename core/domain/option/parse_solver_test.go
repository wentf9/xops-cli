package option

import (
	"bytes"
	"encoding"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

func mustEndpoint(t *testing.T, raw string) netaddr.Endpoint {
	t.Helper()
	ep, err := netaddr.ParseEndpoint(raw)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q) 失败: %v", raw, err)
	}
	return ep
}

func mustCanonicalHost(t *testing.T, raw string) netaddr.CanonicalHost {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(raw)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q) 失败: %v", raw, err)
	}
	return ch
}

func TestParseOptionValidDirectives(t *testing.T) {
	validDirectives := []struct {
		raw string
		key OptionKey
	}{
		{"HostName=10.0.0.1", KeyHostName},
		{"hostname = %h.corp.example.com", KeyHostName},
		{"HostName fe80::1%%eth0", KeyHostName},
		{"PORT 2222", KeyPort},
		{"user=\"alice\"", KeyUser},
		{"proxy_jump='bob@jump.example.com:2200'", KeyProxyJump},
		{"ProxyCommand ssh -W \"%h:%p\" bastion", KeyProxyCommand},
		{"ProxyCommand=\"ssh -W \\\"%h:%p\\\" bastion\"", KeyProxyCommand},
		{`ProxyCommand "C:\Program Files\OpenSSH\ssh.exe" -W %h:%p gw`, KeyProxyCommand},
		{"ControlMaster autoask", KeyControlMaster},
		{"ControlPath \"~/.ssh/cm %C\"", KeyControlPath},
		{"ControlPersist=10m", KeyControlPersist},
		{"ConnectTimeout=15", KeyConnectTimeout},
		{"ConnectTimeout=1m30s", KeyConnectTimeout},
		{"ConnectTimeout=0", KeyConnectTimeout},
		{"ConnectTimeout=none", KeyConnectTimeout},
		{"ServerAliveInterval 0", KeyServerAliveInterval},
		{"ServerAliveInterval 2m", KeyServerAliveInterval},
		{"ServerAliveCountMax 0", KeyServerAliveCountMax},
		{"server_alive_count_max=5", KeyServerAliveCountMax},
		{"cIpHeRs +aes128-ctr", KeyCiphers},
		{"Ciphers -*-cbc,aes???-ctr", KeyCiphers},
		{"MACs -hmac-sha2-256", KeyMACs},
		{"kex_algorithms ^curve25519-sha256", KeyKexAlgorithms},
		{"HostKeyAlgorithms ssh-ed25519", KeyHostKeyAlgorithms},
		{"IdentityFile \"~/.ssh/my key\"", KeyIdentityFile},
		{"CertificateFile ~/.ssh/id-cert.pub", KeyCertificateFile},
		{"IdentitiesOnly yes", KeyIdentitiesOnly},
		{"BatchMode false", KeyBatchMode},
		{"strict_host_key_checking=accept-new", KeyStrictHostKeyChecking},
		{"UserKnownHostsFile \"~/.ssh/known hosts\" ~/.ssh/kh2", KeyUserKnownHostsFile},
		{"UserKnownHostsFile none", KeyUserKnownHostsFile},
		{"ForwardAgent no", KeyForwardAgent},
		{"ForwardAgent yes", KeyForwardAgent},
		{"ForwardAgent $MY_AGENT_SOCK", KeyForwardAgent},
		{"ForwardAgent /tmp/custom-agent.sock", KeyForwardAgent},
		{"ForwardAgent ~/.1password/agent.sock", KeyForwardAgent},
		{"ForwardX11 yes", KeyForwardX11},
		{"ForwardX11 no", KeyForwardX11},
		{"ForwardX11Trusted yes", KeyForwardX11Trusted},
		{"ForwardX11Timeout 20m", KeyForwardX11Timeout},
		{"ForwardX11Timeout none", KeyForwardX11Timeout},
		{"XAuthLocation /usr/bin/xauth", KeyXAuthLocation},
		{`XAuthLocation "/opt/X11/bin/xauth"`, KeyXAuthLocation},
		{"AddressFamily inet6", KeyAddressFamily},
		{"TCPKeepAlive no", KeyTCPKeepAlive},
		{"GlobalKnownHostsFile /etc/ssh/ssh_known_hosts /etc/ssh/kh2", KeyGlobalKnownHostsFile},
		{"GlobalKnownHostsFile none", KeyGlobalKnownHostsFile},
		{"HashKnownHosts yes", KeyHashKnownHosts},
		{"VerifyHostKeyDNS ask", KeyVerifyHostKeyDNS},
		{"IdentityAgent none", KeyIdentityAgent},
		{"IdentityAgent SSH_AUTH_SOCK", KeyIdentityAgent},
		{"IdentityAgent $SSH_CUSTOM_SOCK", KeyIdentityAgent},
		{"IdentityAgent ~/.1password/agent.sock", KeyIdentityAgent},
		{"PubkeyAuthentication no", KeyPubkeyAuthentication},
		{"PasswordAuthentication false", KeyPasswordAuthentication},
		{"KbdInteractiveAuthentication no", KeyKbdInteractiveAuthentication},
		{"ChallengeResponseAuthentication no", KeyKbdInteractiveAuthentication},
		{"PreferredAuthentications publickey,keyboard-interactive,password", KeyPreferredAuthentications},
		{"LocalForward 8080 127.0.0.1:80", KeyLocalForward},
		{`LocalForward "/tmp/my local.sock" /var/run/app.sock`, KeyLocalForward},
		{"RemoteForward 9000 127.0.0.1:9000", KeyRemoteForward},
		{"RemoteForward 127.0.0.1:1080", KeyRemoteForward},
		{"DynamicForward *:1080", KeyDynamicForward},
		{"GatewayPorts clientspecified", KeyGatewayPorts},
		{"ExitOnForwardFailure yes", KeyExitOnForwardFailure},
		{"ClearAllForwardings yes", KeyClearAllForwardings},
		{"StreamLocalBindUnlink yes", KeyStreamLocalBindUnlink},
		{"StreamLocalBindMask 0077", KeyStreamLocalBindMask},
		{"Tunnel point-to-point", KeyTunnel},
		{"TunnelDevice 0:1", KeyTunnelDevice},
		{"RequestTTY force", KeyRequestTTY},
		{"SendEnv LANG \"LC_*\" -LC_ALL", KeySendEnv},
		{`SetEnv FOO=bar MSG="hello world"`, KeySetEnv},
		{"RemoteCommand tmux attach -t %h", KeyRemoteCommand},
		{"RemoteCommand none", KeyRemoteCommand},
		{"EscapeChar ^a", KeyEscapeChar},
		{"EscapeChar none", KeyEscapeChar},
		{"SessionType subsystem", KeySessionType},
		{"StdinNull yes", KeyStdinNull},
		{"ForkAfterAuthentication yes", KeyForkAfterAuthentication},
		{"PermitLocalCommand true", KeyPermitLocalCommand},
		{"LocalCommand echo hello %h %C", KeyLocalCommand},
		{"LocalCommand /usr/local/bin/on-tun %T %h %p", KeyLocalCommand},
		{`LocalCommand "/Users/alice/My Scripts/notify.sh" %h`, KeyLocalCommand},
		{`LocalCommand "/Users/alice/My Scripts/notify.sh"`, KeyLocalCommand},
		{`LocalCommand "$HOME"/bin/setup.sh %T`, KeyLocalCommand},
		{`LocalCommand echo it\'s`, KeyLocalCommand},
		{`ProxyCommand echo \"hi\"`, KeyProxyCommand},
		{`ProxyCommand "a b"c %h`, KeyProxyCommand},
	}
	if specs := RegisteredOptionSpecs(); len(specs) != 56 {
		t.Fatalf("RegisteredOptionSpecs() 期望 56 项，实际 %d", len(specs))
	}
	for _, canonDir := range []string{"CanonicalizeHostname yes", "CanonicalDomains corp.local", "CanonicalizeFallbackLocal yes", "CanonicalizeMaxDots 1", "CanonicalizePermittedCNAMEs *.a:*.b"} {
		if _, err := ParseOption(canonDir); !errors.Is(err, ErrUnknownOption) {
			t.Fatalf("废弃 canonicalize_* 选项 %q 应返回 ErrUnknownOption，实际 err=%v", canonDir, err)
		}
	}
	for _, tc := range validDirectives {
		opt, err := ParseOption(tc.raw)
		if err != nil || !opt.IsValid() || opt.Key() != tc.key || opt.Layer().Validate() != nil {
			t.Fatalf("ParseOption(%q) 失败或异常: err=%v key=%q", tc.raw, err, opt.Key())
		}
	}
	assertParseOptionKVParity(t)
}

func assertParseOptionKVParity(t *testing.T) {
	t.Helper()
	kvKH, err := ParseOptionKV("UserKnownHostsFile", `"~/.ssh/known hosts" ~/.ssh/kh2`)
	if err != nil || !slices.Equal(kvKH.Layer().UserKnownHostsFiles().RawItems(), []string{"~/.ssh/known hosts", "~/.ssh/kh2"}) {
		t.Fatalf("ParseOptionKV(UserKnownHostsFile) 引号路径切分错误: err=%v items=%v", err, kvKH.Layer().UserKnownHostsFiles().RawItems())
	}
	kvEnv, err := ParseOptionKV("SendEnv", `LANG "LC_*" -LC_ALL`)
	if err != nil || !slices.Equal(kvEnv.Layer().SendEnv().Patterns(), []string{"LANG", "LC_*"}) {
		t.Fatalf("ParseOptionKV(SendEnv) 引号切分错误: err=%v pats=%v", err, kvEnv.Layer().SendEnv().Patterns())
	}
	winCmd := `"C:\Program Files\OpenSSH\ssh.exe" -W %h:%p gw`
	kvCmd, err := ParseOptionKV("ProxyCommand", winCmd)
	if err != nil || kvCmd.RawValue() != winCmd {
		t.Fatalf("ParseOptionKV(ProxyCommand) 带引号 arg0 被破坏: err=%v got=%q", err, kvCmd.RawValue())
	}
	quotedOnly := `"/opt/my proxy/bin"`
	kvQuoted, err := ParseOptionKV("ProxyCommand", quotedOnly)
	if err != nil || kvQuoted.RawValue() != quotedOnly {
		t.Fatalf("ParseOptionKV(ProxyCommand) 单令牌外层引号不得被剥离: err=%v got=%q", err, kvQuoted.RawValue())
	}
	kvEqQuoted, err := ParseOption(`ProxyCommand="ssh -W \"%h:%p\" bastion"`)
	if err != nil || kvEqQuoted.RawValue() != `"ssh -W \"%h:%p\" bastion"` {
		t.Fatalf("ParseOption(ProxyCommand=...) 应原样保留外层引号与转义: err=%v got=%q", err, kvEqQuoted.RawValue())
	}
	kvTimeout, err := ParseOptionKV("ConnectTimeout", "1m30s")
	if err != nil || kvTimeout.Layer().ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std() != 90*time.Second {
		t.Fatalf("ParseOptionKV(ConnectTimeout, 1m30s) 解析错误: err=%v", err)
	}
}

func TestParseOptionLayerAndFailClosed(t *testing.T) {
	layer := mustOptionLayer(t, "User alice", "User bob", "SendEnv LANG LC_ALL", "SendEnv -LC_*",
		"IdentityFile ~/.ssh/a", "IdentityFile none", "IdentityFile ~/.ssh/b",
		"UserKnownHostsFile ~/.ssh/kh1", "UserKnownHostsFile ~/.ssh/kh2",
		"Ciphers +aes256-ctr", "Ciphers -aes128-ctr")
	if layer.User().OrElse(Username{}).String() != "alice" ||
		!slices.Equal(layer.SendEnv().Patterns(), []string{"LANG"}) ||
		!slices.Equal(layer.IdentityFiles().RawItems(), []string{"~/.ssh/a"}) || !layer.IdentityFiles().Terminated() ||
		!slices.Equal(layer.UserKnownHostsFiles().RawItems(), []string{"~/.ssh/kh1"}) ||
		layer.Ciphers().String() != "+aes256-ctr" {
		t.Fatalf("ParseOptionLayer 同层折叠语义异常")
	}

	badInputs := []struct {
		raw  string
		want error
	}{
		{"", ErrInvalidOption}, {"   ", ErrInvalidOption}, {"# Port 22", ErrInvalidOption}, {"-oPort=22", ErrInvalidOption},
		{"UnknownOption yes", ErrUnknownOption}, {"Port=", ErrInvalidOption}, {"Port 0", ErrInvalidOption},
		{"Port 022", ErrInvalidOption}, {"Port 65536", ErrInvalidOption}, {"User \"unclosed", ErrInvalidOption},
		{"User bad\"quote", ErrInvalidOption}, {"User -inject", ErrInvalidOption}, {"HostName -inject", ErrInvalidOption},
		{"ConnectTimeout +5", ErrInvalidOption}, {"ConnectTimeout -5", ErrInvalidOption}, {"ConnectTimeout 10x", ErrInvalidOption},
		{"ServerAliveInterval -1", ErrInvalidOption}, {"ServerAliveInterval none", ErrInvalidOption},
		{"ServerAliveCountMax -1", ErrInvalidOption}, {"ServerAliveCountMax 03", ErrInvalidOption}, {"ServerAliveCountMax none", ErrInvalidOption},
		{"BatchMode maybe", ErrInvalidOption}, {"User alice\nPort 22", ErrInvalidOption}, {"User alice\u202ebob", ErrInvalidOption},
		{"IdentityFile /a /b", ErrInvalidOption}, {"CertificateFile /c1 /c2", ErrInvalidOption}, {"IdentityFile \"/a b\" /c", ErrInvalidOption},
		{"UserKnownHostsFile none ~/.ssh/kh2", ErrInvalidPathList}, {"UserKnownHostsFile ~/.ssh/kh1 none", ErrInvalidPathList},
		{"UserKnownHostsFile none none", ErrInvalidPathList},
		{`ProxyCommand "echo hi" "unclosed`, ErrInvalidOption}, {`ProxyCommand echo 'unclosed`, ErrInvalidOption},
		{`ProxyCommand echo \`, ErrInvalidOption}, {`ProxyCommand "" -W %h:%p`, ErrInvalidOption},
		{"ProxyCommand nc %h %p %u", ErrInvalidProxyRoute},
		{"ProxyCommand nc %h %p %j", ErrInvalidProxyRoute}, {"ProxyCommand nc %h %p %T", ErrInvalidProxyRoute},
		{"LocalCommand echo %z", ErrInvalidOption}, {"LocalCommand /usr/local/bin/hook-%T %h", ErrInvalidOption},
		{"LocalCommand exec /bin/%T arg", ErrInvalidOption}, {"ControlPath ~/.ssh/cm-%T", ErrInvalidControlPolicy},
		{"CanonicalizeHostname yes", ErrUnknownOption}, {"CanonicalDomains corp.local", ErrUnknownOption},
		{"CanonicalizeMaxDots 1", ErrUnknownOption}, {"CanonicalizeFallbackLocal yes", ErrUnknownOption},
		{"CanonicalizePermittedCNAMEs *.a:*.b", ErrUnknownOption},
		{"ForwardAgent none", ErrInvalidOption}, {"ForwardAgent $1BAD", ErrInvalidOption},
		{"ForwardAgent ${UNCLOSED", ErrInvalidOption}, {"ForwardAgent /tmp/%z", ErrInvalidOption},
		{"AddressFamily inet4", ErrInvalidOption}, {"TCPKeepAlive maybe", ErrInvalidOption},
		{"GlobalKnownHostsFile none /etc/kh", ErrInvalidPathList}, {"VerifyHostKeyDNS maybe", ErrInvalidOption},
		{"IdentityAgent $1BAD", ErrInvalidOption}, {"ChallengeResponseAuthentication maybe", ErrInvalidOption},
		{"PreferredAuthentications bogus", ErrInvalidOption}, {"LocalForward 1080", ErrInvalidOption},
		{"GatewayPorts bogus", ErrInvalidOption}, {"StreamLocalBindMask 0888", ErrInvalidOption},
		{"Tunnel tap", ErrInvalidOption}, {"TunnelDevice 1:2:3", ErrInvalidOption},
		{"RequestTTY always", ErrInvalidOption}, {"SetEnv NOEQ", ErrInvalidOption},
		{"RemoteCommand echo %z", ErrInvalidOption}, {"EscapeChar ^?", ErrInvalidOption},
		{"SessionType shell", ErrInvalidOption},
	}
	for _, tc := range badInputs {
		if _, err := ParseOption(tc.raw); !errors.Is(err, tc.want) {
			t.Fatalf("ParseOption(%q) 期望 %v，实际 %v", tc.raw, tc.want, err)
		}
	}
	if _, err := ParseStrictHostKeyChecking("yes\n"); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("ParseStrictHostKeyChecking 应拒绝控制字符，实际 %v", err)
	}
	if _, err := ParseOriginKind("managed\r\n"); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("ParseOriginKind 应拒绝控制字符，实际 %v", err)
	}
}

func TestHostNameSpecCanonicalAndZonedIPv6(t *testing.T) {
	for _, bad := range []string{"fe80::1%eth0", "fe80::1%hom0", "a;id%h", "..%h", "bad%z"} {
		if _, err := ParseHostNameSpec(bad); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("ParseHostNameSpec(%q) 应失败关闭，实际 %v", bad, err)
		}
	}
	origWeb := mustCanonicalHost(t, "web01")
	specEsc, err := ParseHostNameSpec("FE80::0001%%hom0")
	if err != nil || specEsc.String() != "fe80::1%%hom0" {
		t.Fatalf("ParseHostNameSpec(%% 转义带区 IPv6) 异常: err=%v str=%q", err, specEsc.String())
	}
	if resolved, err := specEsc.ResolveHost(origWeb); err != nil || resolved.String() != "fe80::1%hom0" {
		t.Fatalf("HostNameSpec.ResolveHost 不得将 %%%%hom0 误判为 %%h: err=%v got=%s", err, resolved)
	}

	zonedHost := mustCanonicalHost(t, "fe80::1%hom0")
	fromHost, err := HostNameSpecFromHost(zonedHost)
	if err != nil || !fromHost.Equal(specEsc) {
		t.Fatalf("HostNameSpecFromHost 规范表示不匹配: err=%v got=%q", err, fromHost.String())
	}
	if resolved, err := fromHost.ResolveHost(origWeb); err != nil || !resolved.Equal(zonedHost) {
		t.Fatalf("HostNameSpecFromHost.ResolveHost 失真: err=%v got=%s", err, resolved)
	}
	rawText, err := fromHost.MarshalText()
	var rt HostNameSpec
	if err != nil || rt.UnmarshalText(rawText) != nil || !rt.Equal(fromHost) {
		t.Fatalf("HostNameSpecFromHost 文本往返非双射: raw=%q", rawText)
	}
	var zeroHost netaddr.CanonicalHost
	if _, err := HostNameSpecFromHost(zeroHost); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("零值 CanonicalHost 应失败关闭，实际 %v", err)
	}
}

func TestPercentCAndTokenExpansion(t *testing.T) {
	gotNoJump, err := ComputePercentC("cachyos-x8664", "example.com", 2222, "alice")
	if err != nil || gotNoJump != "65dd530a34eac12d242e8410cd2a1fcd4a31c687" {
		t.Fatalf("%%C(无跳板) 不匹配: err=%v got=%s", err, gotNoJump)
	}
	gotWithJump, err := ComputeConnectionHash("cachyos-x8664", "example.com", 2222, "alice", "bastion.example.com")
	if err != nil || gotWithJump != "6a3261cba819f18724aab66d963731d4b9514c77" {
		t.Fatalf("%%C(含跳板) 不匹配: err=%v got=%s", err, gotWithJump)
	}

	ctx := TokenContext{
		LocalHost: "workstation.local.lan", TargetHost: "example.com", Port: 2222,
		OriginalHost: "prod-web", LocalUser: "dev", LocalUID: "1000", HomeDir: "/home/dev", JumpHost: "bastion.example.com",
	}
	expanded, err := ExpandPathTokens("%d/.ssh/cm-%L-%l-%n-%h-%p-%r-%u-%i-%j-%%-%C", ctx)
	wantHash, _ := ComputeConnectionHash("workstation.local.lan", "example.com", 2222, "dev", "bastion.example.com")
	wantExpanded := "/home/dev/.ssh/cm-workstation-workstation.local.lan-prod-web-example.com-2222-dev-dev-1000-bastion.example.com-%-" + wantHash
	if err != nil || expanded != wantExpanded {
		t.Fatalf("ExpandPathTokens 展开不符: err=%v\ngot:  %s\nwant: %s", err, expanded, wantExpanded)
	}
	noJumpCtx := ctx
	noJumpCtx.JumpHost = ""
	if s, err := ExpandPathTokens("j=%j", noJumpCtx); err != nil || s != "j=" {
		t.Fatalf("空 %%j 应合法展开为空串: err=%v got=%q", err, s)
	}
	assertPercentFailClosed(t, ctx)
}

func assertPercentFailClosed(t *testing.T, base TokenContext) {
	t.Helper()
	badPathCtx := base
	badPathCtx.RemoteUser = "../root"
	if _, err := ExpandPathTokens("%d/.ssh/%r.sock", badPathCtx); !errors.Is(err, ErrInvalidPercentInput) {
		t.Fatalf("ExpandPathTokens 应阻断目录穿越，实际 %v", err)
	}
	for _, badTpl := range []string{"%z", "trailing%", "bad\nline"} {
		if _, err := ExpandTokens(badTpl, base); !errors.Is(err, ErrInvalidPercentInput) {
			t.Fatalf("ExpandTokens(%q) 应返回 ErrInvalidPercentInput，实际 %v", badTpl, err)
		}
	}
	emptyCases := []struct {
		tpl    string
		mutate func(*TokenContext)
	}{
		{"%d/.ssh/cm", func(c *TokenContext) { c.HomeDir = "" }},
		{"%u", func(c *TokenContext) { c.LocalUser = "" }},
		{"%r", func(c *TokenContext) { c.RemoteUser, c.LocalUser = "", "" }},
		{"%i", func(c *TokenContext) { c.LocalUID = "" }},
		{"%l", func(c *TokenContext) { c.LocalHost = "" }},
		{"%L", func(c *TokenContext) { c.LocalHost = ".onlydot" }},
	}
	for _, tc := range emptyCases {
		c := base
		tc.mutate(&c)
		if _, err := ExpandPathTokens(tc.tpl, c); !errors.Is(err, ErrInvalidPercentInput) {
			t.Fatalf("空字段模板 %q 应失败关闭，实际 %v", tc.tpl, err)
		}
	}
	for _, args := range [][4]string{{"", "example.com", "22", "u"}, {"local", "", "22", "u"}, {"local", "example.com", "22", ""}} {
		if _, err := ComputePercentC(args[0], args[1], 22, args[3]); !errors.Is(err, ErrInvalidPercentInput) {
			t.Fatalf("ComputePercentC(%v) 应失败关闭，实际 %v", args, err)
		}
	}
	if _, err := ComputePercentC("local", "example.com", 0, "u"); !errors.Is(err, ErrInvalidPercentInput) {
		t.Fatalf("端口 0 %%C 应失败关闭")
	}
}

func buildTestRichLayer(t *testing.T) OptionLayer {
	t.Helper()
	return mustOptionLayer(t,
		"HostName %h.corp.example.com", "Port 2299", "User ops",
		"ProxyCommand ssh -W %h:%p corp-gw",
		"ControlMaster auto", "ControlPath ~/.ssh/cm-%C", "ControlPersist 5m",
		"AddressFamily inet6", "ConnectTimeout 30s", "ServerAliveInterval 1m", "ServerAliveCountMax 6", "TCPKeepAlive no", "Ciphers -aes128-ctr",
		"IdentityFile ~/.ssh/id_profile", "IdentityAgent ~/.ssh/corp.sock", "PubkeyAuthentication no",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no", "IdentitiesOnly yes",
		"PreferredAuthentications password", "BatchMode yes",
		"StrictHostKeyChecking no", "UserKnownHostsFile ~/.ssh/profile_kh", "GlobalKnownHostsFile /etc/ssh/corp_kh",
		"HashKnownHosts yes", "VerifyHostKeyDNS yes",
		"ForwardAgent yes", "LocalForward 8080 127.0.0.1:80", "RemoteForward 9000 127.0.0.1:9000", "DynamicForward 1080",
		"GatewayPorts yes", "ExitOnForwardFailure yes", "StreamLocalBindUnlink yes", "StreamLocalBindMask 0077",
		"Tunnel ethernet", "TunnelDevice 1:2",
		"RequestTTY force", "SendEnv APP_*", "SetEnv ENV_A=1", "RemoteCommand id", "EscapeChar none",
		"SessionType subsystem", "StdinNull yes", "ForkAfterAuthentication yes",
		"PermitLocalCommand yes", "LocalCommand id",
	)
}

func TestResolveEffectivePolicyFourSlotManagedAndAdHoc(t *testing.T) {
	baseEP := mustEndpoint(t, "app.internal:22")
	cliOpts := mustOptionLayer(t, "ConnectTimeout 0", "Ciphers ^aes256-gcm@openssh.com")
	nodeOpts := mustOptionLayer(t, "Port 2222", "User deploy", "ConnectTimeout 15s", "ControlPersist 10m")
	profileOpts := mustOptionLayer(t, "Port 2288", "User profileops", "StrictHostKeyChecking yes",
		"UserKnownHostsFile ~/.ssh/xops_profile_kh", "IdentityFile ~/.ssh/id_profile", "ControlMaster auto",
		"ControlPath ~/.ssh/cm-%C", "ControlPersist 8m", "ServerAliveInterval 1m", "ServerAliveCountMax 6")
	globalOpts := mustOptionLayer(t, "StrictHostKeyChecking no", "UserKnownHostsFile ~/.ssh/xops_global_kh",
		"IdentityFile ~/.ssh/id_global", "AddressFamily inet6", "TCPKeepAlive no", "Ciphers -aes128-ctr")

	polManaged, err := ResolveEffectivePolicy(OriginManaged, baseEP, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged) 失败: %v", err)
	}
	assertManagedFourSlotMerged(t, polManaged)

	polAdHoc, err := ResolveEffectivePolicy(OriginAdHoc, baseEP, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginAdHoc) 失败: %v", err)
	}
	assertAdHocFourSlotMerged(t, polAdHoc)
}

func assertManagedFourSlotMerged(t *testing.T, pol EffectivePolicy) {
	t.Helper()
	if !pol.IsValid() || pol.Endpoint().String() != "app.internal:2222" || pol.OriginalHost().String() != "app.internal" {
		t.Fatalf("OriginManaged 端点求解错误: ep=%s orig=%s", pol.Endpoint(), pol.OriginalHost())
	}
	if pol.User().OrElse(Username{}).String() != "deploy" ||
		!slices.Equal(pol.IdentityFiles().RawItems(), []string{"~/.ssh/id_profile", "~/.ssh/id_global"}) ||
		!slices.Equal(pol.UserKnownHostsFiles().RawItems(), []string{"~/.ssh/xops_profile_kh"}) ||
		pol.StrictHostKeyChecking() != StrictHostKeyCheckingYes {
		t.Fatalf("OriginManaged Node > Profile > Global 合并异常")
	}
	perDur, ok := pol.Control().EffectivePersist().Timeout()
	if !pol.Control().IsEnabled() || pol.Control().EffectiveMaster() != ControlMasterAuto ||
		!ok || perDur.Std() != 10*time.Minute || pol.ServerAliveInterval().Std() != 60*time.Second ||
		pol.ServerAliveCountMax() != 6 || pol.AddressFamily() != AddressFamilyInet6 || pol.TCPKeepAlive() {
		t.Fatalf("OriginManaged Control/Transport 优先级合并异常: dur=%v countMax=%d", perDur, pol.ServerAliveCountMax())
	}
	ct, hasCT := pol.ConnectTimeout().Get()
	if !hasCT || ct.Std() != 0 || pol.Ciphers()[0] != "aes256-gcm@openssh.com" || !slices.Contains(pol.Ciphers(), "aes128-ctr") {
		t.Fatalf("OriginManaged CLI ConnectTimeout=0 或 AlgoPolicy FirstWins 异常: hasCT=%v ciphers=%v", hasCT, pol.Ciphers())
	}
}

func assertAdHocFourSlotMerged(t *testing.T, pol EffectivePolicy) {
	t.Helper()
	if !pol.IsValid() || pol.Endpoint().String() != "app.internal:2288" || pol.User().OrElse(Username{}).String() != "profileops" {
		t.Fatalf("OriginAdHoc 应忽略 nodeOpts 并继承 Profile: ep=%s user=%s", pol.Endpoint(), pol.User().OrElse(Username{}))
	}
	perDur, ok := pol.Control().EffectivePersist().Timeout()
	if !ok || perDur.Std() != 8*time.Minute || pol.StrictHostKeyChecking() != StrictHostKeyCheckingYes ||
		pol.AddressFamily() != AddressFamilyInet6 || pol.TCPKeepAlive() {
		t.Fatalf("OriginAdHoc Profile > Global 优先级合并异常: dur=%v", perDur)
	}
}

func TestResolveEffectivePolicyWithOriginalHostAndFailClosed(t *testing.T) {
	baseEP := mustEndpoint(t, "app.internal:22")
	profileOpts := buildTestRichLayer(t)
	cliUser := mustOptionLayer(t, "User cliops")

	polAdHoc, err := ResolveEffectivePolicy(OriginAdHoc, baseEP, cliUser, UnsetOptionLayer(), profileOpts, UnsetOptionLayer())
	if err != nil || polAdHoc.Endpoint().String() != "app.internal.corp.example.com:2299" ||
		polAdHoc.User().OrElse(Username{}).String() != "cliops" ||
		polAdHoc.OriginalHost().String() != "app.internal" || !polAdHoc.PermitLocalCommand() ||
		polAdHoc.LocalCommand().OrElse(SanitizedCmd{}).String() != "id" {
		t.Fatalf("OriginAdHoc CLI>Profile 继承与 HostName %%h 展开错误: err=%v ep=%s", err, polAdHoc.Endpoint())
	}

	polGated, err := ResolveEffectivePolicy(OriginManaged, baseEP, mustOptionLayer(t, "PermitLocalCommand no"), UnsetOptionLayer(), profileOpts, UnsetOptionLayer())
	if err != nil || polGated.LocalCommand().IsSome() {
		t.Fatalf("PermitLocalCommand=no 必须阻断 LocalCommand，实际 err=%v", err)
	}

	polMultiJump, err := ResolveEffectivePolicy(OriginManaged, mustEndpoint(t, "example.com:22"),
		mustOptionLayer(t, "User alice", "Port 2222", "ProxyJump u1@hop1.example.com:2201,u2@[2001:db8::1]:2202"),
		UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(polMultiJump) 失败: %v", err)
	}
	wantMulti, err := ComputeConnectionHash("cachyos-x8664", "example.com", 2222, "alice", "2001:db8::1")
	if gotMulti, err2 := polMultiJump.PercentC("cachyos-x8664", "ignored"); err != nil || err2 != nil || gotMulti != wantMulti {
		t.Fatalf("多跳 %%C 应取末跳无方括号主机名: err=%v got=%s want=%s", err2, gotMulti, wantMulti)
	}
	polCaseJump, err := ResolveEffectivePolicy(OriginManaged, mustEndpoint(t, "example.com:22"),
		mustOptionLayer(t, "User alice", "Port 2222", "ProxyJump ProdBastion"),
		UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer())
	wantCase, _ := ComputeConnectionHash("cachyos-x8664", "example.com", 2222, "alice", "ProdBastion")
	wantLower, _ := ComputeConnectionHash("cachyos-x8664", "example.com", 2222, "alice", "prodbastion")
	if gotCase, err2 := polCaseJump.PercentC("cachyos-x8664", "ignored"); err != nil || err2 != nil || gotCase != wantCase || gotCase == wantLower {
		t.Fatalf("大小写敏感 ProxyJump 别名 %%C 错误: err=%v/%v got=%s want=%s", err, err2, gotCase, wantCase)
	}
	origAlias, err := ParseOriginalHost("prod_db")
	if err != nil || !origAlias.IsValid() || origAlias.String() != "prod_db" {
		t.Fatalf("ParseOriginalHost(prod_db) 失败: (%v, %v)", origAlias, err)
	}
	if _, isCanon := origAlias.CanonicalHost(); isCanon {
		t.Fatal("prod_db 不应判定为 RFC1123 CanonicalHost")
	}
	polAlias, err := ResolveEffectivePolicyWithOriginalHost(OriginManaged, origAlias, 22,
		UnsetOptionLayer(), UnsetOptionLayer(), mustOptionLayer(t, "HostName 192.0.2.10", "Port 2222"), UnsetOptionLayer())
	if err != nil || polAlias.OriginalHost().String() != "prod_db" || polAlias.Endpoint().String() != "192.0.2.10:2222" || polAlias.ServerAliveCountMax() != DefaultServerAliveCountMax {
		t.Fatalf("符号别名求解异常: err=%v orig=%s ep=%s countMax=%d", err, polAlias.OriginalHost(), polAlias.Endpoint(), polAlias.ServerAliveCountMax())
	}
	if _, err := ResolveEffectivePolicyWithOriginalHost(
		OriginManaged,
		origAlias,
		22,
		UnsetOptionLayer(),
		UnsetOptionLayer(),
		UnsetOptionLayer(),
		UnsetOptionLayer(),
	); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("无 HostName 的非 RFC1123 别名应失败关闭，实际 %v", err)
	}
	assertResolveFailClosed(t, baseEP)
}

func assertResolveFailClosed(t *testing.T, baseEP netaddr.Endpoint) {
	t.Helper()
	u := UnsetOptionLayer()
	if _, err := ResolveEffectivePolicy(OriginInvalid, baseEP, u, u, u, u); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("OriginInvalid 应失败关闭，实际 %v", err)
	}
	var zeroEP netaddr.Endpoint
	if _, err := ResolveEffectivePolicy(OriginManaged, zeroEP, u, u, u, u); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("零值 Endpoint 应失败关闭，实际 %v", err)
	}
	if _, err := ResolveEffectivePolicy(OriginManaged, baseEP, u.WithProxyRoute((*ProxyCommandSpec)(nil)), u, u, u); !errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("非法层应失败关闭，实际 %v", err)
	}
	if _, err := ResolveEffectivePolicy(OriginAdHoc, baseEP, u, u.WithProxyRoute((*ProxyCommandSpec)(nil)), u, u); !errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("OriginAdHoc 传入非法 nodeOpts 应失败关闭，实际 %v", err)
	}
	wipeAll := u.WithCiphers(mustAlgoPolicy(t, "-*"))
	if _, err := ResolveEffectivePolicy(OriginManaged, baseEP, wipeAll, u, u, u); !errors.Is(err, ErrEmptyAlgorithmList) {
		t.Fatalf("算法清空应返回 ErrEmptyAlgorithmList，实际 %v", err)
	}
	var zeroPol EffectivePolicy
	if zeroPol.IsValid() || zeroPol.Equal(zeroPol) {
		t.Fatalf("零值 EffectivePolicy 必须失败关闭")
	}
	if _, err := zeroPol.PercentC("local", "user"); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("零值 EffectivePolicy.PercentC 应失败关闭，实际 %v", err)
	}
}

func TestClearAllForwardingsAndIntermediateHopStripping(t *testing.T) {
	ep := mustEndpoint(t, "app.internal:22")
	rich := buildTestRichLayer(t)
	polClear, err := ResolveEffectivePolicy(OriginManaged, ep, mustOptionLayer(t, "ClearAllForwardings yes"), UnsetOptionLayer(), rich, UnsetOptionLayer())
	if err != nil || !polClear.ClearAllForwardings() || !polClear.LocalForwards().IsUnset() ||
		!polClear.RemoteForwards().IsUnset() || !polClear.DynamicForwards().IsUnset() {
		t.Fatalf("ClearAllForwardings=yes 未清空转发: err=%v", err)
	}
	polKeep, err := ResolveEffectivePolicy(OriginManaged, ep, mustOptionLayer(t, "ClearAllForwardings no"), mustOptionLayer(t, "ClearAllForwardings yes"), rich, UnsetOptionLayer())
	if err != nil || polKeep.ClearAllForwardings() || polKeep.LocalForwards().IsUnset() || polKeep.RemoteForwards().IsUnset() || polKeep.DynamicForwards().IsUnset() {
		t.Fatalf("高层 ClearAllForwardings=no 应压制低层 ClearAllForwardings=yes: err=%v", err)
	}
	inter := polKeep.ForIntermediateHop()
	if !inter.IsValid() || inter.ForwardAgent() || !inter.LocalForwards().IsUnset() || !inter.RemoteForwards().IsUnset() ||
		!inter.DynamicForwards().IsUnset() || inter.GatewayPorts() != GatewayPortsNo || inter.ExitOnForwardFailure() ||
		inter.StreamLocalBindUnlink() || inter.StreamLocalBindMask().Value() != DefaultStreamLocalBindMask ||
		inter.Tunnel() != TunnelNo || !inter.TunnelDevice().Equal(DefaultTunnelDeviceSpec()) ||
		inter.RequestTTY() != RequestTTYAuto || !inter.SendEnv().IsUnset() || !inter.SetEnv().IsUnset() ||
		inter.RemoteCommand().IsSome() || !inter.EscapeChar().Equal(DefaultEscapeCharSpec()) ||
		inter.SessionType() != SessionTypeDefault || inter.StdinNull() || inter.ForkAfterAuthentication() ||
		inter.PermitLocalCommand() || inter.LocalCommand().IsSome() {
		t.Fatalf("ForIntermediateHop() 未完整剥离 Forward/Session/LocalExec")
	}
	if inter.AddressFamily() != AddressFamilyInet6 || inter.TCPKeepAlive() || inter.PubkeyAuthentication() ||
		!inter.IdentityAgent().IsSome() || !inter.PreferredAuthentications().IsSome() ||
		inter.GlobalKnownHostsFiles().IsUnset() || !inter.HashKnownHosts() || inter.VerifyHostKeyDNS() != VerifyHostKeyDNSYes {
		t.Fatalf("ForIntermediateHop() 不得剥离 Transport/Auth/Trust 选项")
	}
}

func TestJSONv2DeterministicRoundTrip(t *testing.T) {
	fullLayer := mustOptionLayer(t,
		"HostName %h.prod.example.com", "Port 2222", "User ops",
		"ControlMaster auto", "ControlPath ~/.ssh/cm-%C", "ControlPersist 15m",
		"AddressFamily inet6", "ConnectTimeout 10s", "ServerAliveInterval 30s", "TCPKeepAlive no",
		"Ciphers +aes128-ctr", "MACs -hmac-sha2-256,*sha1*", "KexAlgorithms ^curve25519-sha256", "HostKeyAlgorithms ssh-ed25519",
		"IdentityFile ~/.ssh/id_a", "IdentityFile none", "CertificateFile ~/.ssh/id_a-cert.pub",
		"IdentityAgent ~/.ssh/agent.sock", "PubkeyAuthentication no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
		"IdentitiesOnly yes", "PreferredAuthentications publickey,password", "BatchMode yes",
		"StrictHostKeyChecking accept-new", "UserKnownHostsFile ~/.ssh/kh1 ~/.ssh/kh2", "GlobalKnownHostsFile /etc/ssh/gkh1",
		"HashKnownHosts yes", "VerifyHostKeyDNS ask",
		"ForwardAgent $CUSTOM_AGENT_SOCK", "LocalForward 8080 127.0.0.1:80", "RemoteForward 9000", "DynamicForward *:1080",
		"GatewayPorts clientspecified", "ExitOnForwardFailure yes", "ClearAllForwardings no",
		"StreamLocalBindUnlink yes", "StreamLocalBindMask 0077", "Tunnel point-to-point", "TunnelDevice 0:1",
		"RequestTTY force", "SendEnv LANG LC_* -LC_ALL", `SetEnv FOO=1 MSG="hello world"`,
		"RemoteCommand tmux attach -t %h", "EscapeChar ^a", "SessionType subsystem",
		"StdinNull yes", "ForkAfterAuthentication yes", "PermitLocalCommand yes", "LocalCommand echo connected %h %T",
	).WithProxyRoute(ComposeProxyRoute(mustProxyJump(t, "alice@jump1.example.com:2222,[2001:db8::1]"), mustProxyCmd(t, "ssh -W %h:%p gw")))

	pol, err := ResolveEffectivePolicy(OriginManaged, mustEndpoint(t, "web01.internal:22"), fullLayer, UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy 失败: %v", err)
	}
	b1, err := jsonv2.Marshal(pol, jsonv2.Deterministic(true))
	b2, err2 := jsonv2.Marshal(pol, jsonv2.Deterministic(true))
	if err != nil || err2 != nil || !bytes.Equal(b1, b2) {
		t.Fatalf("Deterministic(true) 编码失败或非确定性: %v / %v", err, err2)
	}
	var decoded EffectivePolicy
	if err := jsonv2.Unmarshal(b1, &decoded); err != nil || !pol.Equal(decoded) {
		t.Fatalf("EffectivePolicy JSON/v2 往返失败: %v", err)
	}

	lb, err := jsonv2.Marshal(fullLayer, jsonv2.Deterministic(true))
	var decodedLayer OptionLayer
	if err != nil || jsonv2.Unmarshal(lb, &decodedLayer) != nil || !fullLayer.Equal(decodedLayer) {
		t.Fatalf("OptionLayer JSON/v2 往返失败")
	}
	if err := jsonv2.Unmarshal([]byte("null"), &decodedLayer); err != nil || !decodedLayer.IsUnset() {
		t.Fatalf("OptionLayer null 解码应返回 Unset")
	}
	if _, err := jsonv2.Marshal(EffectivePolicy{}); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("零值 EffectivePolicy 编码应失败关闭，实际 %v", err)
	}
	assertInvalidEffectivePolicyJSON(t, pol)
	assertInvalidWireJSON(t)
	assertPolymorphicProxyRouteJSON(t)
}

func assertInvalidEffectivePolicyJSON(t *testing.T, validPol EffectivePolicy) {
	t.Helper()
	badPol := validPol
	if err := jsonv2.Unmarshal([]byte(`null`), &badPol); !errors.Is(err, ErrInvalidOrigin) || badPol.IsValid() {
		t.Fatalf("顶层 null 解码 EffectivePolicy 应失败关闭并重置为零值，实际 %v", err)
	}
	if err := jsonv2.Unmarshal([]byte(`nul`), &badPol); err == nil || errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("畸形 JSON 前缀 nul 应保留语法错误而非伪装 ErrInvalidOrigin，实际 %v", err)
	}
	if err := jsonv2.Unmarshal([]byte(`{"origin":"invalid"}`), &badPol); err == nil || badPol.IsValid() {
		t.Fatalf("非法 EffectivePolicy JSON 解码应失败关闭")
	}
}

func assertPolymorphicProxyRouteJSON(t *testing.T) {
	t.Helper()
	var (
		_ jsonv2.MarshalerTo = ProxyUnset{}
		_ jsonv2.MarshalerTo = ProxyDisabled{}
		_ jsonv2.MarshalerTo = ProxyJumpChain{}
		_ jsonv2.MarshalerTo = ProxyCommandSpec{}
	)
	if err := MarshalProxyRouteTo(nil, NewProxyUnset()); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("MarshalProxyRouteTo(nil) 应返回 ErrNilReceiver，实际 %v", err)
	}
	if r, err := UnmarshalProxyRouteFrom(nil); r != nil || !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("UnmarshalProxyRouteFrom(nil) 应返回 (nil, ErrNilReceiver)，实际 (%#v, %v)", r, err)
	}
	if r, err := UnmarshalProxyRouteFrom(jsontext.NewDecoder(bytes.NewReader([]byte(`{"kind":"bogus"}`)))); r != nil || !errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("UnmarshalProxyRouteFrom 失败必须返回 (nil, ErrInvalidProxyRoute)，实际 (%#v, %v)", r, err)
	}
	if _, err := jsonv2.Marshal(ProxyJumpChain{}); !errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("零值 ProxyJumpChain 编码应失败关闭，实际 %v", err)
	}
	if _, err := jsonv2.Marshal(ProxyCommandSpec{}); !errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("零值 ProxyCommandSpec 编码应失败关闭，实际 %v", err)
	}
	bDis, err := jsonv2.Marshal(ProxyDisabled{}, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("ProxyDisabled 编码失败: %v", err)
	}
	rDis, err := UnmarshalProxyRouteFrom(jsontext.NewDecoder(bytes.NewReader(bDis)))
	if err != nil || !EqualProxyRoute(rDis, NewProxyDisabled()) {
		t.Fatalf("UnmarshalProxyRouteFrom(ProxyDisabled) 往返失败: err=%v r=%T", err, rDis)
	}
	shadowed := ComposeProxyRoute(mustProxyJump(t, "bastion.example.com"), mustProxyCmd(t, "ssh -W %h:%p gw"))
	var buf bytes.Buffer
	if err := MarshalProxyRouteTo(jsontext.NewEncoder(&buf), shadowed); err != nil {
		t.Fatalf("MarshalProxyRouteTo 失败: %v", err)
	}
	rShadow, err := UnmarshalProxyRouteFrom(jsontext.NewDecoder(bytes.NewReader(buf.Bytes())))
	if err != nil || !EqualProxyRoute(rShadow, shadowed) {
		t.Fatalf("多态 ProxyRoute JSON 往返不等: err=%v", err)
	}
}

func assertInvalidWireJSON(t *testing.T) {
	t.Helper()
	var pl PathList
	if err := jsonv2.Unmarshal([]byte(`{"state":"bad"}`), &pl); !errors.Is(err, ErrInvalidPathList) {
		t.Fatalf("非法 PathList JSON 应失败关闭，实际 %v", err)
	}
	var kh KnownHostsList
	for _, raw := range []string{`{"state":"bad"}`, `{"state":"set"}`, `{"state":"disabled","items":["~/.ssh/a"]}`, `{"state":"set","items":["~/.ssh/a"],"terminated":true}`} {
		if err := jsonv2.Unmarshal([]byte(raw), &kh); !errors.Is(err, ErrInvalidPathList) {
			t.Fatalf("非法 KnownHostsList JSON %s 应失败关闭，实际 %v", raw, err)
		}
	}
	var ap AlgoPolicy
	for _, raw := range []string{`{"op":"bad"}`, `{"op":"exact"}`, `{"op":"exact","tokens":["aes*"]}`, `{"op":"unset","tokens":["a"]}`} {
		if err := jsonv2.Unmarshal([]byte(raw), &ap); !errors.Is(err, ErrInvalidAlgoPolicy) {
			t.Fatalf("非法 AlgoPolicy JSON %s 应失败关闭，实际 %v", raw, err)
		}
	}
	var ef EnvFilter
	if err := jsonv2.Unmarshal([]byte(`{"added":["BAD=NAME"]}`), &ef); !errors.Is(err, ErrInvalidEnvFilter) {
		t.Fatalf("非法 EnvFilter JSON 应失败关闭，实际 %v", err)
	}
	assertInvalidControlAndLayerWireJSON(t)
}

func assertInvalidControlAndLayerWireJSON(t *testing.T) {
	t.Helper()
	var cp ControlPolicy
	if err := jsonv2.Unmarshal([]byte(`{"master":"bogus"}`), &cp); !errors.Is(err, ErrInvalidControlPolicy) {
		t.Fatalf("非法 ControlPolicy JSON 应失败关闭，实际 %v", err)
	}
	if err := jsonv2.Unmarshal([]byte(`{"literal_path":true}`), &cp); !errors.Is(err, ErrInvalidControlPolicy) {
		t.Fatalf("无路径的 literal_path=true 应失败关闭，实际 %v", err)
	}
	var l OptionLayer
	for _, raw := range []string{`{"proxy":{"kind":"unknown"}}`, `{"proxy":{"kind":"disabled","hops":["a"]}}`, `{"proxy":{"kind":"command","command":"nc %h %p","scope":"all"}}`} {
		if err := jsonv2.Unmarshal([]byte(raw), &l); !errors.Is(err, ErrInvalidProxyRoute) {
			t.Fatalf("非法 ProxyRoute JSON %s 应失败关闭，实际 %v", raw, err)
		}
	}
	if err := jsonv2.Unmarshal([]byte(`{"local_command":"echo %z"}`), &l); !errors.Is(err, ErrInvalidOption) || !errors.Is(err, ErrInvalidPercentInput) || errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("非法 LocalCommand 占位符 JSON 应返回 ErrInvalidOption+ErrInvalidPercentInput 且非 ErrInvalidProxyRoute，实际 %v", err)
	}
	if err := jsonv2.Unmarshal([]byte(`{"local_command":"/bin/%T arg"}`), &l); !errors.Is(err, ErrInvalidOption) || !errors.Is(err, ErrInvalidPercentInput) || errors.Is(err, ErrInvalidProxyRoute) {
		t.Fatalf("LocalCommand argv[0] 含 %%T 的 JSON 应返回 ErrInvalidOption+ErrInvalidPercentInput，实际 %v", err)
	}
	for _, badLayerJSON := range []string{
		`{"local_forwards":["1080"]}`, `{"local_forwards":["0 127.0.0.1:80"]}`, `{"address_family":"inet4"}`, `{"verify_host_key_dns":"bad"}`,
		`{"stream_local_bind_mask":"0999"}`, `{"tunnel_device":"a:b"}`, `{"set_env":[{"name":"1BAD","value":"x"}]}`,
		`{"identity_agent":"$1BAD"}`, `{"preferred_authentications":"bogus"}`, `{"escape_char":"^?"}`,
	} {
		if err := jsonv2.Unmarshal([]byte(badLayerJSON), &l); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("非法 OptionLayer JSON %s 期望 ErrInvalidOption，实际 %v", badLayerJSON, err)
		}
	}
	for _, cfRaw := range []string{"User alice\u200bbob", "User alice\U000e0041"} {
		if _, err := ParseOption(cfRaw); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("Unicode Cf 载荷 %q 应失败关闭，实际 %v", cfRaw, err)
		}
	}
}

func TestTextCodecsRoundTripAndNilReceiver(t *testing.T) {
	cmd, err := NewSanitizedCmd("echo hi")
	if err != nil {
		t.Fatalf("NewSanitizedCmd 失败: %v", err)
	}
	per, err := ParseControlPersist("300s")
	if err != nil {
		t.Fatalf("ParseControlPersist 失败: %v", err)
	}
	u, err := ParseUsername("alice")
	if err != nil {
		t.Fatalf("ParseUsername 失败: %v", err)
	}
	hn, err := ParseHostNameSpec("%h.example.com")
	if err != nil {
		t.Fatalf("ParseHostNameSpec 失败: %v", err)
	}

	var dstMaster ControlMasterMode
	var dstPersist ControlPersistSpec
	assertTextRoundTrip(t, mustPathEntry(t, "~/.ssh/id_%r"), new(PathEntry))
	assertTextRoundTrip(t, mustHop(t, "alice@[2001:db8::1]:2222"), new(HopTarget))
	assertTextRoundTrip(t, cmd, new(SanitizedCmd))
	assertTextRoundTrip(t, ControlMasterAutoAsk, &dstMaster)
	assertTextRoundTrip(t, per, &dstPersist)
	assertTextRoundTrip(t, KeyStrictHostKeyChecking, new(OptionKey))
	assertTextRoundTrip(t, StrictHostKeyCheckingAcceptNew, new(StrictHostKeyCheckingMode))
	assertTextRoundTrip(t, u, new(Username))
	assertTextRoundTrip(t, hn, new(HostNameSpec))
	origHost, err := ParseOriginalHost("prod_db")
	if err != nil {
		t.Fatalf("ParseOriginalHost 失败: %v", err)
	}
	assertTextRoundTrip(t, origHost, new(OriginalHostSpec))
	assertTextRoundTrip(t, OriginAdHoc, new(OriginKind))
	assertNewTextCodecsRoundTrip(t)

	if err := (*PathEntry)(nil).UnmarshalText([]byte("~/.ssh/a")); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil PathEntry.UnmarshalText 应返回 ErrNilReceiver，实际 %v", err)
	}
	if err := (*EffectivePolicy)(nil).UnmarshalJSONFrom(nil); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil EffectivePolicy.UnmarshalJSONFrom 应返回 ErrNilReceiver，实际 %v", err)
	}
}

type textValCodec interface {
	encoding.TextAppender
	encoding.TextMarshaler
}

type textRoundTripTarget interface {
	encoding.TextMarshaler
	encoding.TextUnmarshaler
}

func assertTextRoundTrip(t *testing.T, val textValCodec, dst textRoundTripTarget) {
	t.Helper()
	raw, err := val.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText(%T) 失败: %v", val, err)
	}
	appended, err := val.AppendText([]byte("prefix:"))
	if err != nil || string(appended) != "prefix:"+string(raw) {
		t.Fatalf("AppendText(%T) 不一致: got=%q want=%q err=%v", val, appended, "prefix:"+string(raw), err)
	}
	if err := dst.UnmarshalText(raw); err != nil {
		t.Fatalf("UnmarshalText(%T, %q) 失败: %v", val, raw, err)
	}
	reEncoded, err := dst.MarshalText()
	if err != nil || !bytes.Equal(raw, reEncoded) {
		t.Fatalf("文本往返(%T) 不一致: %q != %q", val, raw, reEncoded)
	}
}

func assertNewTextCodecsRoundTrip(t *testing.T) {
	t.Helper()
	df, _ := ParseDynamicForward("127.0.0.1:1080")
	lf, _ := ParseLocalForward("8080 127.0.0.1:80")
	rfDyn, _ := ParseRemoteForward("*:9090")
	mask, _ := ParseStreamLocalBindMask("0077")
	tdev, _ := ParseTunnelDevice("1:2")
	ia, _ := ParseIdentityAgent("$CUSTOM_AGENT")
	pa, _ := ParsePreferredAuthentications("publickey,password")
	esc, _ := ParseEscapeChar("^a")
	rcmd, _ := ParseRemoteCommand("tmux attach -t %h")

	var dstDF ForwardEndpoint
	var dstLF, dstRFDyn ForwardSpec
	var dstMask StreamLocalBindMask
	var dstTDev TunnelDeviceSpec
	var dstIA IdentityAgentSpec
	var dstPA PreferredAuthList
	var dstEsc EscapeCharSpec
	var dstRCmd RemoteCommandSpec
	var dstFA ForwardAgentSpec
	var dstLocalCmd SanitizedCmd
	faCustom, _ := ParseForwardAgent("$CUSTOM_AGENT")
	assertTextRoundTrip(t, AddressFamilyInet6, new(AddressFamily))
	assertTextRoundTrip(t, VerifyHostKeyDNSAsk, new(VerifyHostKeyDNSMode))
	assertTextRoundTrip(t, GatewayPortsClientSpecified, new(GatewayPortsMode))
	assertTextRoundTrip(t, TunnelPointToPoint, new(TunnelMode))
	assertTextRoundTrip(t, RequestTTYForce, new(RequestTTYMode))
	assertTextRoundTrip(t, SessionTypeSubsystem, new(SessionTypeMode))
	assertTextRoundTrip(t, df, &dstDF)
	assertTextRoundTrip(t, lf, &dstLF)
	assertTextRoundTrip(t, rfDyn, &dstRFDyn)
	assertTextRoundTrip(t, mask, &dstMask)
	assertTextRoundTrip(t, tdev, &dstTDev)
	assertTextRoundTrip(t, ia, &dstIA)
	assertTextRoundTrip(t, pa, &dstPA)
	assertTextRoundTrip(t, esc, &dstEsc)
	assertTextRoundTrip(t, rcmd, &dstRCmd)
	assertTextRoundTrip(t, faCustom, &dstFA)
	if err := dstLocalCmd.UnmarshalText([]byte("echo %T %h")); !errors.Is(err, ErrInvalidProxyRoute) || !errors.Is(err, ErrInvalidPercentInput) || dstLocalCmd.IsValid() {
		t.Fatalf("SanitizedCmd.UnmarshalText 必须拒绝 %%T 并归零，实际 err=%v valid=%v", err, dstLocalCmd.IsValid())
	}
}

func TestDefaultOptionLayer_AntiHangKeepaliveAndHostKeyCertAlgos(t *testing.T) {
	baseEP := mustEndpoint(t, "default-check.internal:22")
	unset := UnsetOptionLayer()
	pol, err := ResolveEffectivePolicy(OriginManaged, baseEP, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(defaults): %v", err)
	}
	if ct, ok := pol.ConnectTimeout().Get(); !ok || ct.Std() != DefaultConnectTimeout {
		t.Fatalf("默认 ConnectTimeout = (%v, %v), 期望 %v", ct, ok, DefaultConnectTimeout)
	}
	if got := pol.ServerAliveInterval().Std(); got != DefaultServerAliveInterval {
		t.Fatalf("默认 ServerAliveInterval = %v, 期望 %v", got, DefaultServerAliveInterval)
	}
	if got := pol.ServerAliveCountMax(); got != DefaultServerAliveCountMax {
		t.Fatalf("默认 ServerAliveCountMax = %d, 期望 %d", got, DefaultServerAliveCountMax)
	}
	algos := pol.HostKeyAlgorithms()
	for _, want := range []string{"ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521-cert-v01@openssh.com"} {
		if !slices.Contains(algos, want) {
			t.Fatalf("默认 HostKeyAlgorithms 缺少 %s: %v", want, algos)
		}
	}

	disabledCLI := mustOptionLayer(t, "ConnectTimeout none", "ServerAliveInterval 0")
	polOff, err := ResolveEffectivePolicy(OriginManaged, baseEP, disabledCLI, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(disabled): %v", err)
	}
	if ct, ok := polOff.ConnectTimeout().Get(); !ok || ct.Std() != 0 {
		t.Fatalf("显式 ConnectTimeout=none 期望 Some(0), 实际 (%v, %v)", ct, ok)
	}
	if got := polOff.ServerAliveInterval().Std(); got != 0 {
		t.Fatalf("显式 ServerAliveInterval=0 期望 0, 实际 %v", got)
	}
}
