package openssh_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/option"
)

func parseSSHGBool(t *testing.T, key, raw string) bool {
	t.Helper()
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yes", "true":
		return true
	case "no", "false":
		return false
	default:
		t.Fatalf("ssh -G %s 返回非法布尔值 %q", key, raw)
		return false
	}
}

func parseSSHGEscapeChar(t *testing.T, raw string) option.EscapeCharSpec {
	t.Helper()
	norm := strings.TrimSpace(raw)
	if strings.HasPrefix(norm, `\^`) {
		norm = norm[1:]
	}
	spec, err := option.ParseEscapeChar(norm)
	if err != nil {
		t.Fatalf("解析 ssh -G escapechar=%q 失败: %v", raw, err)
	}
	return spec
}

func parseSSHGSetEnv(t *testing.T, lines []string) map[string]string {
	t.Helper()
	if len(lines) == 0 {
		return nil
	}
	out := make(map[string]string, len(lines))
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("ssh -G setenv 行格式非法: %q", line)
		}
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

func equalStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func parseSSHGForwardSpecs(t *testing.T, lines []string, remote bool) []option.ForwardSpec {
	t.Helper()
	out := make([]option.ForwardSpec, 0, len(lines))
	for _, line := range lines {
		spec := parseSingleSSHGForwardLine(t, line, remote)
		out = append(out, spec)
	}
	return out
}

func parseSingleSSHGForwardLine(t *testing.T, line string, remote bool) option.ForwardSpec {
	t.Helper()
	bindTok, destTok, hasDest := strings.Cut(strings.TrimSpace(line), " ")
	bindNorm := normalizeSSHGEndpointToken(bindTok)
	if remote && (!hasDest || destTok == "[socks]:0") {
		spec, err := option.ParseRemoteForward(bindNorm)
		if err != nil {
			t.Fatalf("解析 ssh -G 反向动态转发 %q 失败: %v", line, err)
		}
		return spec
	}
	destNorm := normalizeSSHGEndpointToken(strings.TrimSpace(destTok))
	raw := bindNorm + " " + destNorm
	if remote {
		spec, err := option.ParseRemoteForward(raw)
		if err != nil {
			t.Fatalf("解析 ssh -G remoteforward %q (norm=%q) 失败: %v", line, raw, err)
		}
		return spec
	}
	spec, err := option.ParseLocalForward(raw)
	if err != nil {
		t.Fatalf("解析 ssh -G localforward %q (norm=%q) 失败: %v", line, raw, err)
	}
	return spec
}

func parseSSHGDynamicForwards(t *testing.T, lines []string, localFwds []option.ForwardSpec) []option.ForwardEndpoint {
	t.Helper()
	out := make([]option.ForwardEndpoint, 0, len(lines))
	for _, line := range lines {
		norm := normalizeSSHGEndpointToken(strings.TrimSpace(line))
		ep, err := option.ParseDynamicForward(norm)
		if err != nil {
			t.Fatalf("解析 ssh -G dynamicforward %q (norm=%q) 失败: %v", line, norm, err)
		}
		// OpenSSH readconf.c dump_config 会对 StreamLocal LocalForward（connect_port=PORT_STREAMLOCAL<0）
		// 额外输出一条同名 dynamicforward 影子行；比对 DynamicForward 时过滤该已知转储副作用。
		if ep.IsUnix() && isStreamLocalLocalForwardBind(ep, localFwds) {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func isStreamLocalLocalForwardBind(ep option.ForwardEndpoint, localFwds []option.ForwardSpec) bool {
	return slices.ContainsFunc(localFwds, func(f option.ForwardSpec) bool {
		return f.Bind().IsUnix() && f.Bind().Equal(ep)
	})
}

func normalizeSSHGEndpointToken(tok string) string {
	if !strings.HasPrefix(tok, "[") {
		return tok
	}
	closeIdx := strings.IndexByte(tok, ']')
	if closeIdx <= 1 {
		return tok
	}
	inner := tok[1:closeIdx]
	// IPv6 地址保留方括号；OpenSSH dump 对 IPv4/域名/通配符附加的 [...] 还原为无方括号规范形式。
	if strings.ContainsRune(inner, ':') {
		return tok
	}
	return inner + tok[closeIdx+1:]
}

func assertDiffVarNone(t *testing.T, dump sshGDump, eff option.EffectivePolicy) {
	t.Helper()
	if !eff.GlobalKnownHostsFiles().IsDisabled() || !strings.EqualFold(dump.single["globalknownhostsfile"], "none") {
		t.Fatalf("GlobalKnownHostsFile none 失配: disabled=%v ssh-G=%q", eff.GlobalKnownHostsFiles().IsDisabled(), dump.single["globalknownhostsfile"])
	}
	if ag, ok := eff.IdentityAgent().Get(); !ok || !ag.IsDisabled() || !strings.EqualFold(dump.single["identityagent"], "none") {
		t.Fatalf("IdentityAgent none 失配: ag=(%v,%v) ssh-G=%q", ag, ok, dump.single["identityagent"])
	}
	rc, rcOK := eff.RemoteCommand().Get()
	if !rcOK || !rc.IsDisabled() || (dump.single["remotecommand"] != "" && !strings.EqualFold(dump.single["remotecommand"], "none")) {
		t.Fatalf("RemoteCommand none 失配: rc=(%v,%v) ssh-G=%q", rc, rcOK, dump.single["remotecommand"])
	}
	if !eff.EscapeChar().IsDisabled() || !strings.EqualFold(dump.single["escapechar"], "none") {
		t.Fatalf("EscapeChar none 失配: esc=%v ssh-G=%q", eff.EscapeChar(), dump.single["escapechar"])
	}
	if eff.TunnelDevice().String() != dump.single["tunneldevice"] || eff.TunnelDevice().String() != "0:any" {
		t.Fatalf("TunnelDevice 0 失配: got=%q ssh-G=%q", eff.TunnelDevice(), dump.single["tunneldevice"])
	}
	if !equalStringMap(eff.SetEnv().Map(), parseSSHGSetEnv(t, dump.multi["setenv"])) {
		t.Fatalf("SetEnv 同行去重与首条指令胜出失配: got=%v ssh-G=%v", eff.SetEnv().Map(), dump.multi["setenv"])
	}
}

func assertDiffVarSockAndEnv(t *testing.T, dumpSock sshGDump, effSock option.EffectivePolicy, dumpEnv sshGDump, effEnv option.EffectivePolicy) {
	t.Helper()
	if ag, ok := effSock.IdentityAgent().Get(); !ok || !ag.IsSSHAuthSock() || dumpSock.single["identityagent"] != "SSH_AUTH_SOCK" {
		t.Fatalf("IdentityAgent SSH_AUTH_SOCK 失配: ag=(%v,%v) ssh-G=%q", ag, ok, dumpSock.single["identityagent"])
	}
	if !effSock.EscapeChar().Equal(parseSSHGEscapeChar(t, dumpSock.single["escapechar"])) {
		t.Fatalf("EscapeChar \"#\" 失配: got=%v ssh-G=%q", effSock.EscapeChar(), dumpSock.single["escapechar"])
	}
	if effSock.Tunnel() != option.TunnelYes || dumpSock.single["tunnel"] != "point-to-point" {
		t.Fatalf("Tunnel yes 失配: got=%v ssh-G=%q", effSock.Tunnel(), dumpSock.single["tunnel"])
	}
	if ag, ok := effEnv.IdentityAgent().Get(); !ok || ag.EnvVarName() != "CUSTOM_AGENT_SOCK" || dumpEnv.single["identityagent"] != "$CUSTOM_AGENT_SOCK" {
		t.Fatalf("IdentityAgent $ENV 失配: ag=(%v,%v) ssh-G=%q", ag, ok, dumpEnv.single["identityagent"])
	}
}
