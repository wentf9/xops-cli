package optkit

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ApplyCommonSSHOccurrence 按单个 cliflag.Occurrence 单趟回放 8 项通用 OpenSSH 标志
// （port/user/identity/jump/option/cipher/ipv4/ipv6），保序遵循真实 OpenSSH 语义（R-M4）：
//   - port/user/jump/option/cipher 经 ApplyOptionKV/ApplyRawOption 走 First-Wins，identity 累加；
//   - ipv4/ipv6 对齐 OpenSSH ssh.c 显式 `-4`/`-6` 末次覆写（后置 `-o AddressFamily=...` 仍走 First-Wins 不覆写已设值）。
func ApplyCommonSSHOccurrence(occ cliflag.Occurrence, layer *option.OptionLayer) (bool, error) {
	if layer == nil {
		return false, nil
	}
	label := OccFlagLabel(occ)
	switch occ.ID {
	case "port":
		return true, ApplyOptionKV(layer, "Port", occ.Value, label)
	case "user":
		return true, ApplyOptionKV(layer, "User", occ.Value, label)
	case "identity":
		return true, applyIdentityFileWithLabel(layer, occ.Value, label)
	case "jump":
		return true, ApplyOptionKV(layer, "ProxyJump", occ.Value, label)
	case "option":
		return true, applyRawOptionWithLabel(layer, occ.Value, label)
	case "cipher":
		return true, ApplyOptionKV(layer, "Ciphers", occ.Value, label)
	case "ipv4":
		return applyAddressFamilyOccurrence(occ, option.AddressFamilyInet, label, layer)
	case "ipv6":
		return applyAddressFamilyOccurrence(occ, option.AddressFamilyInet6, label, layer)
	default:
		return false, nil
	}
}

func applyAddressFamilyOccurrence(occ cliflag.Occurrence, family option.AddressFamily, label string, layer *option.OptionLayer) (bool, error) {
	if !occ.BoolVal {
		if occ.IsShort {
			return true, i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", label), i18n.Str("value", "false"))
		}
		flagName := strings.TrimPrefix(label, "--")
		return true, i18n.EF(ErrUsage, i18n.KeyCLIInvalidBoolFlag, i18n.BoundStr("flag", flagName), i18n.Str("value", "false"))
	}
	*layer = layer.WithAddressFamily(family)
	return true, nil
}

// ApplyCommonSSHShortOption 解析各远程命令共用的 OpenSSH 短选项（-p/-l/-i/-J/-o/-c/-4/-6）；
// `-4`/`-6` 对齐 OpenSSH ssh.c 末次覆写 AddressFamily，`-p/-l/-J/-o/-c` 走 First-Wins，`-i` 累加。
func ApplyCommonSSHShortOption(cur *FlagCursor, flagChar byte, remainder string, layer *option.OptionLayer) (handled, consumedRest bool, err error) {
	switch flagChar {
	case '4':
		*layer = layer.WithAddressFamily(option.AddressFamilyInet)
		return true, false, nil
	case '6':
		*layer = layer.WithAddressFamily(option.AddressFamilyInet6)
		return true, false, nil
	case 'p', 'l', 'i', 'J', 'o', 'c':
		val, err := cur.ConsumeShortArg(flagChar, remainder)
		if err != nil {
			return true, true, err
		}
		return true, true, applySSHValueFlag(flagChar, val, layer)
	default:
		return false, false, nil
	}
}

func applySSHValueFlag(flagChar byte, val string, layer *option.OptionLayer) error {
	switch flagChar {
	case 'p':
		return ApplyOptionKV(layer, "Port", val, "-p")
	case 'l':
		return ApplyOptionKV(layer, "User", val, "-l")
	case 'J':
		return ApplyOptionKV(layer, "ProxyJump", val, "-J")
	case 'i':
		return ApplyIdentityFile(layer, val)
	case 'o':
		return ApplyRawOption(layer, val)
	case 'c':
		return ApplyOptionKV(layer, "Ciphers", val, "-c")
	default:
		return i18n.EF(ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.Str("flag", string(flagChar)))
	}
}

// ApplyOptionKV 使用 core/domain/option 严格解析单条 OpenSSH 键值指令并按序折叠入 Tier-1 选项层。
func ApplyOptionKV(layer *option.OptionLayer, key, val, flagLabel string) error {
	parsed, err := option.ParseOptionKV(key, val)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", val))
	}
	*layer = layer.ApplyParsedOption(parsed)
	return nil
}

// ApplyIdentityFile 直接经 option.ParsePathListEntries 构造并累加入 Tier-1，
// 使含空格的跨平台本地密钥路径（如 Windows 用户目录）与 `-i none` 均能免引号安全解析。
func ApplyIdentityFile(layer *option.OptionLayer, val string) error {
	return applyIdentityFileWithLabel(layer, val, "-i")
}

func applyIdentityFileWithLabel(layer *option.OptionLayer, val, flagLabel string) error {
	pl, err := option.ParsePathListEntries([]string{val})
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", val))
	}
	*layer = layer.Compose(option.UnsetOptionLayer().WithIdentityFiles(pl))
	return nil
}

// ApplyRawOption 严格经 option.ParseOption 解析 `-o Key=Value` 指令并折叠入 Tier-1。
func ApplyRawOption(layer *option.OptionLayer, directive string) error {
	return applyRawOptionWithLabel(layer, directive, "-o")
}

func applyRawOptionWithLabel(layer *option.OptionLayer, directive, flagLabel string) error {
	parsed, err := option.ParseOption(directive)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", directive))
	}
	*layer = layer.ApplyParsedOption(parsed)
	return nil
}

// ParseForwardFlagSpec 按 OpenSSH `-L` / `-R` / `-D` 语法解析强类型 engine.ForwardSpec。
func ParseForwardFlagSpec(dir engine.ForwardDirection, raw string) (spec engine.ForwardSpec, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return spec, i18n.EF(ErrUsage, i18n.KeyCLIForwardEmpty)
	}
	if dir == engine.ForwardDynamic {
		if isUnixSocketSpec(trimmed) {
			return engine.NewTypedForwardSpec(engine.ForwardDynamic, engine.ForwardEndpointUnix, trimmed, engine.ForwardEndpointInvalid, "")
		}
		bindAddr, bErr := normalizeTCPBindAddr(trimmed)
		if bErr != nil {
			return spec, bErr
		}
		return engine.NewForwardSpec(engine.ForwardDynamic, bindAddr, "")
	}
	if dir != engine.ForwardLocal && dir != engine.ForwardRemote {
		return spec, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidDir, i18n.Str("dir", dir.String()))
	}
	parts, pErr := splitForwardFields(trimmed)
	if pErr != nil {
		return spec, pErr
	}
	return buildLocalOrRemoteForwardSpec(dir, parts, trimmed)
}

func buildLocalOrRemoteForwardSpec(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	switch len(parts) {
	case 1:
		if dir == engine.ForwardRemote && !isUnixSocketSpec(parts[0]) {
			bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
			if bErr != nil {
				return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			return engine.NewTypedForwardSpec(engine.ForwardRemote, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointInvalid, "")
		}
		return spec, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	case 2:
		return parseTwoPartForward(dir, parts, raw)
	case 3:
		return parseThreePartForward(dir, parts, raw)
	case 4:
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		targetAddr, tErr := joinTCPHostPort(parts[2], parts[3], false)
		if tErr != nil {
			return spec, i18n.WrapS(ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewForwardSpec(dir, bindAddr, targetAddr)
	default:
		return spec, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
}

func parseTwoPartForward(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	if isUnixSocketSpec(parts[0]) && isUnixSocketSpec(parts[1]) {
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointUnix, parts[0], engine.ForwardEndpointUnix, parts[1])
	}
	if !isUnixSocketSpec(parts[0]) && isUnixSocketSpec(parts[1]) {
		bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
		if bErr != nil {
			return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointUnix, parts[1])
	}
	if dir == engine.ForwardRemote && !isUnixSocketSpec(parts[0]) && !isUnixSocketSpec(parts[1]) {
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(engine.ForwardRemote, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointInvalid, "")
	}
	return spec, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
}

func parseThreePartForward(dir engine.ForwardDirection, parts []string, raw string) (spec engine.ForwardSpec, err error) {
	switch {
	case isUnixSocketSpec(parts[0]):
		targetAddr, tErr := joinTCPHostPort(parts[1], parts[2], false)
		if tErr != nil {
			return spec, i18n.WrapS(ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointUnix, parts[0], engine.ForwardEndpointTCP, targetAddr)
	case isUnixSocketSpec(parts[2]):
		bindAddr, bErr := joinTCPHostPort(parts[0], parts[1], true)
		if bErr != nil {
			return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewTypedForwardSpec(dir, engine.ForwardEndpointTCP, bindAddr, engine.ForwardEndpointUnix, parts[2])
	default:
		bindAddr, bErr := joinTCPHostPort("127.0.0.1", parts[0], true)
		if bErr != nil {
			return spec, i18n.WrapS(ErrUsage, bErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		targetAddr, tErr := joinTCPHostPort(parts[1], parts[2], false)
		if tErr != nil {
			return spec, i18n.WrapS(ErrUsage, tErr, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
		}
		return engine.NewForwardSpec(dir, bindAddr, targetAddr)
	}
}

// ParseTUNForwardSpec 解析 OpenSSH `-w local_tun[:remote_tun]` 规格为强类型 ForwardTUN ForwardSpec。
func ParseTUNForwardSpec(mode engine.TUNMode, raw string) (spec engine.ForwardSpec, err error) {
	if !mode.IsValid() {
		mode = engine.TUNModePointToPoint
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return spec, i18n.EF(ErrUsage, i18n.KeyCLITUNEmpty)
	}
	localPart, remotePart, hasRemote := strings.Cut(trimmed, ":")
	if !hasRemote {
		remotePart = "any"
	}
	localUnit, lErr := parseTUNUnit(localPart)
	if lErr != nil {
		return spec, lErr
	}
	remoteUnit, rErr := parseTUNUnit(remotePart)
	if rErr != nil {
		return spec, rErr
	}
	tun, tErr := engine.NewTUNSpec(mode, localUnit, remoteUnit)
	if tErr != nil {
		return spec, i18n.WrapS(ErrUsage, tErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "-w"), i18n.BoundStr("value", raw))
	}
	return engine.NewForwardTUNSpec(tun)
}

func parseTUNUnit(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "any") {
		return engine.TUNUnitAny, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLITUNInvalidUnit, i18n.BoundStr("value", raw))
	}
	return uint32(v), nil
}

func normalizeTCPBindAddr(raw string) (string, error) {
	parts, err := splitForwardFields(raw)
	if err != nil {
		return "", err
	}
	switch len(parts) {
	case 1:
		return joinTCPHostPort("127.0.0.1", parts[0], true)
	case 2:
		return joinTCPHostPort(parts[0], parts[1], true)
	default:
		return "", i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
}

func joinTCPHostPort(hostRaw, portRaw string, allowZeroPort bool) (string, error) {
	host := strings.TrimSpace(hostRaw)
	switch host {
	case "":
		host = "127.0.0.1"
	case "*":
		host = "0.0.0.0"
	}
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		return "", i18n.WrapS(ErrUsage, err, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", hostRaw))
	}
	portTrim := strings.TrimSpace(portRaw)
	if allowZeroPort && portTrim == "0" {
		return ch.Bracketed() + ":0", nil
	}
	portNum, err := netaddr.ParsePort(portTrim)
	if err != nil {
		return "", i18n.WrapS(ErrUsage, err, i18n.KeyCLIForwardInvalidPort, i18n.BoundStr("port", portRaw))
	}
	hp, err := netaddr.NewHostPort(ch, portNum)
	if err != nil {
		return "", err
	}
	return hp.String(), nil
}

func isUnixSocketSpec(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/")
}

// splitForwardFields 按冒号拆分转发规则，尊重方括号 IPv6 字面量（如 [::1]:8080:[::1]:80）。
func splitForwardFields(raw string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBracket := false
	for i := range len(raw) {
		ch := raw[i]
		switch ch {
		case '[':
			if inBracket {
				return nil, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			inBracket = true
			cur.WriteByte(ch)
		case ']':
			if !inBracket {
				return nil, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
			}
			inBracket = false
			cur.WriteByte(ch)
		case ':':
			if !inBracket {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if inBracket {
		return nil, i18n.EF(ErrUsage, i18n.KeyCLIForwardInvalidSpec, i18n.BoundStr("spec", raw))
	}
	parts = append(parts, cur.String())
	return parts, nil
}
