package clikit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ApplyCommonSSHOccurrence 对齐 OpenSSH ssh.c 优先级约定：显式 -4/-6 末次覆写，-p/-l/-J/-c 与 -o（含 AddressFamily）走 First-Wins，-i 累加。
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

func ApplyOptionKV(layer *option.OptionLayer, key, val, flagLabel string) error {
	parsed, err := option.ParseOptionKV(key, val)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", val))
	}
	*layer = layer.ApplyParsedOption(parsed)
	return nil
}

// applyIdentityFileWithLabel 绕过通用 KV 分词直调 ParsePathListEntries，使含空格的跨平台密钥路径（如 Windows 用户目录）与 -i none 免引号安全解析。
func applyIdentityFileWithLabel(layer *option.OptionLayer, val, flagLabel string) error {
	pl, err := option.ParsePathListEntries([]string{val})
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", val))
	}
	*layer = layer.Compose(option.UnsetOptionLayer().WithIdentityFiles(pl))
	return nil
}

func applyRawOptionWithLabel(layer *option.OptionLayer, directive, flagLabel string) error {
	parsed, err := option.ParseOption(directive)
	if err != nil {
		return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", directive))
	}
	*layer = layer.ApplyParsedOption(parsed)
	return nil
}
