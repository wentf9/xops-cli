package sshfmt

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// ConfigDumpEntry 描述 `ssh -G` 展开配置中的单条已建模 OpenSSH 选项（全小写 OpenSSH 指令名 + 规范值切片）。
type ConfigDumpEntry struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type sshConfigDumpView struct {
	OK           bool                `json:"ok"`
	Target       string              `json:"target"`
	OriginalHost string              `json:"original_host,omitzero"`
	Origin       string              `json:"origin"`
	Endpoint     string              `json:"endpoint"`
	OptionCount  int                 `json:"option_count"`
	Entries      []ConfigDumpEntry   `json:"entries"`
	Options      map[string][]string `json:"options"`
}

// BuildSSHConfigDumpEntries 按 option.RegisteredOptionSpecs 确定性顺序构造全部 57 项建模 OpenSSH 选项展开视图。
func BuildSSHConfigDumpEntries(pol option.EffectivePolicy) []ConfigDumpEntry {
	entries := make([]ConfigDumpEntry, 0, 57)
	entries = appendTargetDumpEntries(entries, pol)
	entries = appendMuxDumpEntries(entries, pol)
	entries = appendTransportDumpEntries(entries, pol)
	entries = appendAuthDumpEntries(entries, pol)
	entries = appendTrustDumpEntries(entries, pol)
	entries = appendForwardDumpEntries(entries, pol)
	entries = appendSessionDumpEntries(entries, pol)
	entries = appendLocalExecDumpEntries(entries, pol)
	return entries
}

// RenderSSHConfigDump 渲染 `ssh -G` 零拨号生效策略快照（支持 OpenSSH 风格全小写 `key value` 文本与 `--json`）。
func RenderSSHConfigDump(rt *clikit.Runtime, resolved engine.ResolvedTarget, jsonOut bool) int {
	pol := resolved.Policy()
	entries := BuildSSHConfigDumpEntries(pol)
	optMap := make(map[string][]string, len(entries))
	for _, entry := range entries {
		optMap[entry.Key] = entry.Values
	}
	view := sshConfigDumpView{
		OK:           true,
		Target:       resolved.NodeID(),
		OriginalHost: pol.OriginalHost().String(),
		Origin:       pol.Origin().String(),
		Endpoint:     pol.Endpoint().String(),
		OptionCount:  len(entries),
		Entries:      entries,
		Options:      optMap,
	}
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		for _, entry := range entries {
			writeConfigDumpEntry(w, entry)
		}
	})
}

func writeConfigDumpEntry(w io.Writer, entry ConfigDumpEntry) {
	if len(entry.Values) == 0 {
		_, _ = fmt.Fprintf(w, "%s none\n", entry.Key)
		return
	}
	for _, v := range entry.Values {
		_, _ = fmt.Fprintf(w, "%s %s\n", entry.Key, v)
	}
}

func appendTargetDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	userVal := "none"
	if u, ok := pol.User().Get(); ok {
		userVal = u.String()
	}
	proxyJump, proxyCmd := formatProxyRouteDump(pol.Proxy())
	canonDomains := "none"
	if d := pol.CanonicalDomains(); d.IsSet() {
		canonDomains = d.String()
	}
	canonCNAMEs := "none"
	if c := pol.CanonicalizePermittedCNAMEs(); c.IsSet() {
		canonCNAMEs = c.String()
	}
	return append(entries,
		scalarEntry("hostname", pol.Endpoint().Host().String()),
		scalarEntry("port", strconv.FormatUint(uint64(pol.Endpoint().Port()), 10)),
		scalarEntry("user", userVal),
		scalarEntry("proxyjump", proxyJump),
		scalarEntry("proxycommand", proxyCmd),
		scalarEntry("canonicalizehostname", nonEmptyOr(pol.CanonicalizeHostname().String(), "no")),
		scalarEntry("canonicaldomains", canonDomains),
		scalarEntry("canonicalizemaxdots", strconv.Itoa(pol.CanonicalizeMaxDots())),
		scalarEntry("canonicalizefallbacklocal", yesNo(pol.CanonicalizeFallbackLocal())),
		scalarEntry("canonicalizepermittedcnames", canonCNAMEs),
	)
}

func appendMuxDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	ctrl := pol.Control()
	ctrlPath := "none"
	if p := ctrl.Path(); p.IsEnabled() {
		ctrlPath = p.String()
	}
	ctrlPersist := "no"
	if p := ctrl.Persist(); !p.IsUnset() {
		ctrlPersist = nonEmptyOr(p.String(), "no")
	}
	return append(entries,
		scalarEntry("controlmaster", nonEmptyOr(ctrl.Master().String(), "no")),
		scalarEntry("controlpath", ctrlPath),
		scalarEntry("controlpersist", ctrlPersist),
	)
}

func appendTransportDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	ctVal := "none"
	if ct, ok := pol.ConnectTimeout().Get(); ok {
		ctVal = strconv.FormatInt(int64(ct.Std()/time.Second), 10)
	}
	saiVal := strconv.FormatInt(int64(pol.ServerAliveInterval().Std()/time.Second), 10)
	return append(entries,
		scalarEntry("addressfamily", nonEmptyOr(pol.AddressFamily().String(), "any")),
		scalarEntry("connecttimeout", ctVal),
		scalarEntry("serveraliveinterval", saiVal),
		scalarEntry("serveralivecountmax", strconv.FormatUint(uint64(pol.ServerAliveCountMax()), 10)),
		scalarEntry("tcpkeepalive", yesNo(pol.TCPKeepAlive())),
		scalarEntry("ciphers", nonEmptyOr(strings.Join(pol.Ciphers(), ","), "none")),
		scalarEntry("macs", nonEmptyOr(strings.Join(pol.MACs(), ","), "none")),
		scalarEntry("kexalgorithms", nonEmptyOr(strings.Join(pol.KexAlgorithms(), ","), "none")),
		scalarEntry("hostkeyalgorithms", nonEmptyOr(strings.Join(pol.HostKeyAlgorithms(), ","), "none")),
	)
}

func appendAuthDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	idAgent := "none"
	if ag, ok := pol.IdentityAgent().Get(); ok {
		idAgent = nonEmptyOr(ag.String(), "none")
	}
	prefAuth := "none"
	if pa, ok := pol.PreferredAuthentications().Get(); ok {
		prefAuth = nonEmptyOr(pa.String(), "none")
	}
	return append(entries,
		multiEntry("identityfile", pathListItems(pol.IdentityFiles())),
		multiEntry("certificatefile", pathListItems(pol.CertificateFiles())),
		scalarEntry("identityagent", idAgent),
		scalarEntry("pubkeyauthentication", yesNo(pol.PubkeyAuthentication())),
		scalarEntry("passwordauthentication", yesNo(pol.PasswordAuthentication())),
		scalarEntry("kbdinteractiveauthentication", yesNo(pol.KbdInteractiveAuthentication())),
		scalarEntry("identitiesonly", yesNo(pol.IdentitiesOnly())),
		scalarEntry("preferredauthentications", prefAuth),
		scalarEntry("batchmode", yesNo(pol.BatchMode())),
	)
}

func appendTrustDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	return append(entries,
		scalarEntry("stricthostkeychecking", nonEmptyOr(pol.StrictHostKeyChecking().String(), "ask")),
		scalarEntry("userknownhostsfile", formatKnownHostsDump(pol.UserKnownHostsFiles())),
		scalarEntry("globalknownhostsfile", formatKnownHostsDump(pol.GlobalKnownHostsFiles())),
		scalarEntry("hashknownhosts", yesNo(pol.HashKnownHosts())),
		scalarEntry("verifyhostkeydns", nonEmptyOr(pol.VerifyHostKeyDNS().String(), "no")),
	)
}

func appendForwardDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	return append(entries,
		scalarEntry("forwardagent", nonEmptyOr(pol.ForwardAgentSpec().String(), "no")),
		multiEntry("localforward", pol.LocalForwards().RawItems()),
		multiEntry("remoteforward", pol.RemoteForwards().RawItems()),
		multiEntry("dynamicforward", pol.DynamicForwards().RawItems()),
		scalarEntry("gatewayports", nonEmptyOr(pol.GatewayPorts().String(), "no")),
		scalarEntry("exitonforwardfailure", yesNo(pol.ExitOnForwardFailure())),
		scalarEntry("clearallforwardings", yesNo(pol.ClearAllForwardings())),
		scalarEntry("streamlocalbindunlink", yesNo(pol.StreamLocalBindUnlink())),
		scalarEntry("streamlocalbindmask", nonEmptyOr(pol.StreamLocalBindMask().String(), "0177")),
		scalarEntry("tunnel", nonEmptyOr(pol.Tunnel().String(), "no")),
		scalarEntry("tunneldevice", nonEmptyOr(pol.TunnelDevice().String(), "any:any")),
	)
}

func appendSessionDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	remoteCmd := "none"
	if rc, ok := pol.RemoteCommand().Get(); ok {
		remoteCmd = nonEmptyOr(rc.String(), "none")
	}
	return append(entries,
		scalarEntry("requesttty", nonEmptyOr(pol.RequestTTY().String(), "auto")),
		multiEntry("sendenv", pol.SendEnv().Patterns()),
		scalarEntry("setenv", formatSetEnvDump(pol.SetEnv())),
		scalarEntry("remotecommand", remoteCmd),
		scalarEntry("escapechar", nonEmptyOr(pol.EscapeChar().String(), "~")),
		scalarEntry("sessiontype", nonEmptyOr(pol.SessionType().String(), "default")),
		scalarEntry("stdinnull", yesNo(pol.StdinNull())),
		scalarEntry("forkafterauthentication", yesNo(pol.ForkAfterAuthentication())),
	)
}

func appendLocalExecDumpEntries(entries []ConfigDumpEntry, pol option.EffectivePolicy) []ConfigDumpEntry {
	localCmd := "none"
	if lc, ok := pol.LocalCommand().Get(); ok {
		localCmd = nonEmptyOr(lc.String(), "none")
	}
	return append(entries,
		scalarEntry("permitlocalcommand", yesNo(pol.PermitLocalCommand())),
		scalarEntry("localcommand", localCmd),
	)
}

func formatProxyRouteDump(route option.ProxyRoute) (proxyJump, proxyCmd string) {
	switch v := route.(type) {
	case nil, *option.ProxyUnset, *option.ProxyDisabled:
		return "none", "none"
	case *option.ProxyJumpChain:
		if !v.IsValid() {
			return "none", "none"
		}
		hops := v.Hops().Slice()
		parts := make([]string, len(hops))
		for i, h := range hops {
			parts[i] = h.String()
		}
		return strings.Join(parts, ","), "none"
	case *option.ProxyCommandSpec:
		if !v.IsValid() {
			return "none", "none"
		}
		return "none", v.Command().String()
	default:
		return "none", "none"
	}
}

func pathListItems(pl option.PathList) []string {
	if !pl.IsSet() {
		return nil
	}
	return pl.RawItems()
}

func formatKnownHostsDump(kh option.KnownHostsList) string {
	if !kh.IsSet() {
		return "none"
	}
	return nonEmptyOr(strings.Join(kh.RawItems(), " "), "none")
}

func formatSetEnvDump(es option.EnvSet) string {
	items := es.Items()
	if len(items) == 0 {
		return "none"
	}
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = it.String()
	}
	return strings.Join(parts, " ")
}

func scalarEntry(key, val string) ConfigDumpEntry {
	return ConfigDumpEntry{Key: key, Values: []string{nonEmptyOr(val, "none")}}
}

func multiEntry(key string, vals []string) ConfigDumpEntry {
	if len(vals) == 0 {
		return ConfigDumpEntry{Key: key, Values: []string{"none"}}
	}
	return ConfigDumpEntry{Key: key, Values: vals}
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
