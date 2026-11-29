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

func bindStr[T any](parse func(string) (T, error), set func(OptionLayer, T) OptionLayer) func(*OptionLayer, string) error {
	return func(l *OptionLayer, val string) error {
		v, err := parse(val)
		if err == nil {
			*l = set(*l, v)
		}
		return err
	}
}
func bindTokens[T any](parse func([]string) (T, error), set func(OptionLayer, T) OptionLayer) func(*OptionLayer, []string) error {
	return func(l *OptionLayer, toks []string) error {
		v, err := parse(toks)
		if err == nil {
			*l = set(*l, v)
		}
		return err
	}
}
func bindCtrl[T any](parse func(string) (T, error), with func(ControlPolicy, T) ControlPolicy) func(*OptionLayer, string) error {
	return func(l *OptionLayer, val string) error {
		v, err := parse(val)
		if err == nil {
			*l = l.WithControlPolicy(with(UnsetControlPolicy(), v))
		}
		return err
	}
}
func bindBool(set func(OptionLayer, bool) OptionLayer) func(*OptionLayer, string) error {
	return bindStr(func(s string) (bool, error) { return optparse.ParseSSHBool(s, ErrInvalidOption) }, set)
}

func applyOptionField(l *OptionLayer, key OptionKey, tokens []string, val string) error {
	if fn, ok := tokenOptionDispatch()[key]; ok {
		return fn(l, tokens)
	}
	if fn, ok := scalarOptionDispatch()[key]; ok {
		return fn(l, val)
	}
	return domi18n.EF(ErrUnknownOption, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "option"), domi18n.BoundStr("value", string(key)))
}

func tokenOptionDispatch() map[OptionKey]func(*OptionLayer, []string) error {
	return map[OptionKey]func(*OptionLayer, []string) error{
		KeyIdentityFile:                bindTokens(ParsePathListEntries, OptionLayer.WithIdentityFiles),
		KeyCertificateFile:             bindTokens(ParsePathListEntries, OptionLayer.WithCertificateFiles),
		KeyUserKnownHostsFile:          bindTokens(ParseKnownHostsList, OptionLayer.WithUserKnownHostsFiles),
		KeyGlobalKnownHostsFile:        bindTokens(ParseKnownHostsList, OptionLayer.WithGlobalKnownHostsFiles),
		KeyLocalForward:                bindTokens(ParseLocalForwardList, OptionLayer.WithLocalForwards),
		KeyRemoteForward:               bindTokens(ParseRemoteForwardList, OptionLayer.WithRemoteForwards),
		KeyDynamicForward:              bindTokens(ParseDynamicForwardList, OptionLayer.WithDynamicForwards),
		KeySendEnv:                     bindTokens(ParseEnvFilterTokens, OptionLayer.WithSendEnv),
		KeySetEnv:                      bindTokens(ParseEnvSetTokens, OptionLayer.WithSetEnv),
		KeyCanonicalDomains:            bindTokens(ParseCanonicalDomains, OptionLayer.WithCanonicalDomains),
		KeyCanonicalizePermittedCNAMEs: bindTokens(ParseCanonicalizePermittedCNAMEs, OptionLayer.WithCanonicalizePermittedCNAMEs),
	}
}

func scalarOptionDispatch() map[OptionKey]func(*OptionLayer, string) error {
	parseDur := func(allowNone bool) func(string) (algebraic.Duration, error) {
		return func(s string) (algebraic.Duration, error) {
			return optparse.ParseNonNegativeOpenSSHDuration(s, allowNone, ErrInvalidOption)
		}
	}
	return map[OptionKey]func(*OptionLayer, string) error{
		KeyHostName:                     bindStr(ParseHostNameSpec, OptionLayer.WithHostName),
		KeyPort:                         bindStr(func(s string) (uint16, error) { return optparse.ParseStrictPortNumber(s, ErrInvalidOption) }, OptionLayer.WithPort),
		KeyUser:                         bindStr(ParseUsername, OptionLayer.WithUser),
		KeyProxyJump:                    bindStr(ParseProxyJump, OptionLayer.WithProxyRoute),
		KeyProxyCommand:                 bindStr(ParseProxyCommand, OptionLayer.WithProxyRoute),
		KeyCanonicalizeHostname:         bindStr(ParseCanonicalizeMode, OptionLayer.WithCanonicalizeHostname),
		KeyCanonicalizeMaxDots:          bindStr(func(s string) (int, error) { return optparse.ParseCanonicalizeMaxDots(s, ErrInvalidOption) }, OptionLayer.WithCanonicalizeMaxDots),
		KeyCanonicalizeFallbackLocal:    bindBool(OptionLayer.WithCanonicalizeFallbackLocal),
		KeyControlMaster:                bindCtrl(ParseControlMasterMode, ControlPolicy.WithMaster),
		KeyControlPath:                  bindCtrl(ParseControlPath, ControlPolicy.WithPath),
		KeyControlPersist:               bindCtrl(ParseControlPersist, ControlPolicy.WithPersist),
		KeyAddressFamily:                bindStr(ParseAddressFamily, OptionLayer.WithAddressFamily),
		KeyConnectTimeout:               bindStr(parseDur(true), OptionLayer.WithConnectTimeout),
		KeyServerAliveInterval:          bindStr(parseDur(false), OptionLayer.WithServerAliveInterval),
		KeyServerAliveCountMax:          bindStr(func(s string) (uint32, error) { return optparse.ParseNonNegativeUint32(s, ErrInvalidOption) }, OptionLayer.WithServerAliveCountMax),
		KeyTCPKeepAlive:                 bindBool(OptionLayer.WithTCPKeepAlive),
		KeyCiphers:                      bindStr(ParseAlgoPolicy, OptionLayer.WithCiphers),
		KeyMACs:                         bindStr(ParseAlgoPolicy, OptionLayer.WithMACs),
		KeyKexAlgorithms:                bindStr(ParseAlgoPolicy, OptionLayer.WithKexAlgorithms),
		KeyHostKeyAlgorithms:            bindStr(ParseAlgoPolicy, OptionLayer.WithHostKeyAlgorithms),
		KeyIdentityAgent:                bindStr(ParseIdentityAgent, OptionLayer.WithIdentityAgent),
		KeyPubkeyAuthentication:         bindBool(OptionLayer.WithPubkeyAuthentication),
		KeyPasswordAuthentication:       bindBool(OptionLayer.WithPasswordAuthentication),
		KeyKbdInteractiveAuthentication: bindBool(OptionLayer.WithKbdInteractiveAuthentication),
		KeyIdentitiesOnly:               bindBool(OptionLayer.WithIdentitiesOnly),
		KeyPreferredAuthentications:     bindStr(ParsePreferredAuthentications, OptionLayer.WithPreferredAuthentications),
		KeyBatchMode:                    bindBool(OptionLayer.WithBatchMode),
		KeyStrictHostKeyChecking:        bindStr(ParseStrictHostKeyChecking, OptionLayer.WithStrictHostKeyChecking),
		KeyHashKnownHosts:               bindBool(OptionLayer.WithHashKnownHosts),
		KeyVerifyHostKeyDNS:             bindStr(ParseVerifyHostKeyDNS, OptionLayer.WithVerifyHostKeyDNS),
		KeyForwardAgent:                 bindStr(ParseForwardAgent, OptionLayer.WithForwardAgentSpec),
		KeyGatewayPorts:                 bindStr(ParseGatewayPorts, OptionLayer.WithGatewayPorts),
		KeyExitOnForwardFailure:         bindBool(OptionLayer.WithExitOnForwardFailure),
		KeyClearAllForwardings:          bindBool(OptionLayer.WithClearAllForwardings),
		KeyStreamLocalBindUnlink:        bindBool(OptionLayer.WithStreamLocalBindUnlink),
		KeyStreamLocalBindMask:          bindStr(ParseStreamLocalBindMask, OptionLayer.WithStreamLocalBindMask),
		KeyTunnel:                       bindStr(ParseTunnelMode, OptionLayer.WithTunnel),
		KeyTunnelDevice:                 bindStr(ParseTunnelDevice, OptionLayer.WithTunnelDevice),
		KeyRequestTTY:                   bindStr(ParseRequestTTYMode, OptionLayer.WithRequestTTY),
		KeyRemoteCommand:                bindStr(ParseRemoteCommand, OptionLayer.WithRemoteCommand),
		KeyEscapeChar:                   bindStr(ParseEscapeChar, OptionLayer.WithEscapeChar),
		KeySessionType:                  bindStr(ParseSessionTypeMode, OptionLayer.WithSessionType),
		KeyStdinNull:                    bindBool(OptionLayer.WithStdinNull),
		KeyForkAfterAuthentication:      bindBool(OptionLayer.WithForkAfterAuthentication),
		KeyPermitLocalCommand:           bindBool(OptionLayer.WithPermitLocalCommand),
		KeyLocalCommand:                 bindStr(NewLocalSanitizedCmd, OptionLayer.WithLocalCommand),
	}
}
