package option

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// ParsedOption 表示经严格语法与值域校验的单条 OpenSSH 选项解析结果；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ParsedOption struct {
	key      OptionKey
	spec     OptionSpec
	rawValue string
	layer    OptionLayer
	valid    bool
}

// IsValid、Key、Spec、RawValue 与 Layer 为 ParsedOption 只读访问器。
func (p ParsedOption) IsValid() bool      { return p.valid }
func (p ParsedOption) Key() OptionKey     { return p.key }
func (p ParsedOption) Spec() OptionSpec   { return p.spec }
func (p ParsedOption) RawValue() string   { return p.rawValue }
func (p ParsedOption) Layer() OptionLayer { return p.layer.clone() }

// ParseOption、ParseOptionKV 与 ParseOptionLayer 严格解析并折叠单条或多条 OpenSSH 指令（大小写无关，未知/畸形/注入一律失败关闭）。
func ParseOption(directive string) (ParsedOption, error) {
	t := strings.TrimSpace(directive)
	if optparse.HasForbiddenControlChar(directive) || t == "" || t[0] == '#' || t[0] == '-' {
		return ParsedOption{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "directive"), domi18n.BoundStr("value", directive))
	}
	rawKey, rawVal, err := optparse.SplitDirectiveKV(t, ErrInvalidOption)
	if err != nil {
		return ParsedOption{}, err
	}
	return parseOptionWithRawValue(rawKey, rawVal)
}
func ParseOptionKV(key, value string) (ParsedOption, error) {
	t := strings.TrimSpace(value)
	if optparse.HasForbiddenControlChar(key) || optparse.HasForbiddenControlChar(value) || t == "" {
		return ParsedOption{}, domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "option"))
	}
	return parseOptionWithRawValue(key, t)
}
func ParseOptionLayer(directives ...string) (OptionLayer, error) {
	acc := UnsetOptionLayer()
	for _, raw := range directives {
		parsed, err := ParseOption(raw)
		if err != nil {
			return UnsetOptionLayer(), err
		}
		acc = acc.ApplyParsedOption(parsed)
	}
	return acc, nil
}

func parseOptionWithRawValue(rawKey, rawVal string) (ParsedOption, error) {
	key, ok := CanonicalOptionKey(rawKey)
	if !ok {
		return ParsedOption{}, domi18n.EF(ErrUnknownOption, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "option"), domi18n.BoundStr("value", rawKey))
	}
	entry, _ := optparse.LookupSpec(string(key))
	spec := OptionSpec{OptionKey(entry.Key), entry.OpenSSHName, OptionClass(entry.Class), entry.WholeLineCommand}
	tokens, rawOut, err := optparse.ParseDirectiveValues(rawVal, entry, ErrInvalidOption)
	if err != nil {
		return ParsedOption{}, err
	}
	var l OptionLayer
	if err := applyOptionField(&l, spec.Key, tokens, rawOut); err != nil {
		return ParsedOption{}, err
	}
	return ParsedOption{spec.Key, spec, rawOut, l, true}, nil
}

func applyWith[A, T any](l *OptionLayer, arg A, parse func(A) (T, error), set func(OptionLayer, T) OptionLayer) error {
	v, err := parse(arg)
	if err == nil {
		*l = set(*l, v)
	}
	return err
}
func applyOptionField(l *OptionLayer, key OptionKey, tokens []string, val string) error {
	switch key {
	case KeyHostName:
		return applyWith(l, val, ParseHostNameSpec, OptionLayer.WithHostName)
	case KeyPort:
		return applyWith(l, val, func(s string) (uint16, error) { return optparse.ParseStrictPortNumber(s, ErrInvalidOption) }, OptionLayer.WithPort)
	case KeyUser:
		return applyWith(l, val, ParseUsername, OptionLayer.WithUser)
	case KeyProxyJump:
		return applyWith(l, val, ParseProxyJump, OptionLayer.WithProxyRoute)
	case KeyProxyCommand:
		return applyWith(l, val, ParseProxyCommand, OptionLayer.WithProxyRoute)
	case KeyControlMaster:
		return applyControl(l, val, ParseControlMasterMode, ControlPolicy.WithMaster)
	case KeyControlPath:
		return applyControl(l, val, ParseControlPath, ControlPolicy.WithPath)
	case KeyControlPersist:
		return applyControl(l, val, ParseControlPersist, ControlPolicy.WithPersist)
	case KeyConnectTimeout, KeyServerAliveInterval:
		allowNone := key == KeyConnectTimeout
		set := map[OptionKey]func(OptionLayer, algebraic.Duration) OptionLayer{KeyConnectTimeout: OptionLayer.WithConnectTimeout, KeyServerAliveInterval: OptionLayer.WithServerAliveInterval}[key]
		return applyWith(l, val, func(s string) (algebraic.Duration, error) {
			return optparse.ParseNonNegativeOpenSSHDuration(s, allowNone, ErrInvalidOption)
		}, set)
	case KeyServerAliveCountMax:
		return applyWith(l, val, func(s string) (uint32, error) { return optparse.ParseNonNegativeUint32(s, ErrInvalidOption) }, OptionLayer.WithServerAliveCountMax)
	case KeyCiphers, KeyMACs, KeyKexAlgorithms, KeyHostKeyAlgorithms:
		return applyWith(l, val, ParseAlgoPolicy, map[OptionKey]func(OptionLayer, AlgoPolicy) OptionLayer{
			KeyCiphers: OptionLayer.WithCiphers, KeyMACs: OptionLayer.WithMACs,
			KeyKexAlgorithms: OptionLayer.WithKexAlgorithms, KeyHostKeyAlgorithms: OptionLayer.WithHostKeyAlgorithms,
		}[key])
	case KeyIdentityFile, KeyCertificateFile:
		return applyWith(l, tokens, ParsePathListEntries, map[OptionKey]func(OptionLayer, PathList) OptionLayer{
			KeyIdentityFile: OptionLayer.WithIdentityFiles, KeyCertificateFile: OptionLayer.WithCertificateFiles,
		}[key])
	case KeyUserKnownHostsFile:
		return applyWith(l, tokens, ParseKnownHostsList, OptionLayer.WithUserKnownHostsFiles)
	case KeyStrictHostKeyChecking:
		return applyWith(l, val, ParseStrictHostKeyChecking, OptionLayer.WithStrictHostKeyChecking)
	case KeySendEnv:
		return applyWith(l, tokens, ParseEnvFilterTokens, OptionLayer.WithSendEnv)
	case KeyLocalCommand:
		return applyWith(l, val, NewLocalSanitizedCmd, OptionLayer.WithLocalCommand)
	case KeyIdentitiesOnly, KeyBatchMode, KeyForwardAgent, KeyPermitLocalCommand:
		return applyWith(l, val, func(s string) (bool, error) { return optparse.ParseSSHBool(s, ErrInvalidOption) }, map[OptionKey]func(OptionLayer, bool) OptionLayer{
			KeyIdentitiesOnly: OptionLayer.WithIdentitiesOnly, KeyBatchMode: OptionLayer.WithBatchMode,
			KeyForwardAgent: OptionLayer.WithForwardAgent, KeyPermitLocalCommand: OptionLayer.WithPermitLocalCommand,
		}[key])
	default:
		return domi18n.EF(ErrUnknownOption, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "option"), domi18n.BoundStr("value", string(key)))
	}
}
func applyControl[T any](l *OptionLayer, val string, parse func(string) (T, error), with func(ControlPolicy, T) ControlPolicy) error {
	v, err := parse(val)
	if err == nil {
		*l = l.WithControlPolicy(with(UnsetControlPolicy(), v))
	}
	return err
}
