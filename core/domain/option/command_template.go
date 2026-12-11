package option

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type TokenContext struct {
	LocalHost    string
	TargetHost   string
	Port         uint16
	RemoteUser   string
	OriginalHost string
	LocalUser    string
	LocalUID     string
	HomeDir      string
	JumpHost     string
	TunnelDevice string
}

//xops:opaque
//xops:failclosed
type CommandTemplate struct {
	tokens     []commandToken
	optionName string
	isLocal    bool
	valid      bool
}

func parseProxyCommandTemplateRaw(raw string) (CommandTemplate, error) {
	t, err := validateSanitizedCmdWithTokens(raw, allowedProxyCmdPercentTokens, ErrInvalidProxyRoute, ErrInvalidPercentInput)
	if err != nil {
		return CommandTemplate{}, err
	}
	toks, err := splitCommandTemplate(t, "ProxyCommand", ErrInvalidProxyRoute)
	if err != nil {
		return CommandTemplate{}, err
	}
	return CommandTemplate{tokens: toks, optionName: "ProxyCommand", isLocal: false, valid: true}, nil
}

func parseLocalCommandTemplateRaw(raw string) (CommandTemplate, error) {
	t, err := validateLocalSanitizedCmd(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return CommandTemplate{}, err
	}
	toks, err := splitCommandTemplate(t, "LocalCommand", ErrInvalidOption)
	if err != nil {
		return CommandTemplate{}, err
	}
	if !validateCommandTokenPercents(toks[0], allowedPathPercentTokens) {
		return CommandTemplate{}, domi18n.WrapS(ErrInvalidOption, ErrInvalidPercentInput, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "LocalCommand"))
	}
	return CommandTemplate{tokens: toks, optionName: "LocalCommand", isLocal: true, valid: true}, nil
}

func expandProxyCommandRaw(raw string, ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	tpl, err := parseProxyCommandTemplateRaw(raw)
	if err != nil {
		return nil, err
	}
	return tpl.Expand(ctx, lookupEnv)
}
func expandLocalCommandRaw(raw string, ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	tpl, err := parseLocalCommandTemplateRaw(raw)
	if err != nil {
		return nil, err
	}
	return tpl.Expand(ctx, lookupEnv)
}

func (c CommandTemplate) IsValid() bool { return c.valid && len(c.tokens) > 0 }
func (c CommandTemplate) IsZero() bool  { return !c.IsValid() }
func (c CommandTemplate) IsLocal() bool { return c.valid && c.isLocal }
func (c CommandTemplate) TokenCount() int {
	if !c.IsValid() {
		return 0
	}
	return len(c.tokens)
}

func (c CommandTemplate) Expand(ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	if !c.IsValid() {
		return nil, ErrInvalidOption
	}
	baseErr, allowed := ErrInvalidProxyRoute, allowedProxyCmdPercentTokens
	if c.isLocal {
		baseErr, allowed = ErrInvalidOption, allowedLocalCmdPercentTokens
	}
	return expandCommandTokens(c.tokens, ctx, allowed, c.isLocal, lookupEnv, c.optionName, baseErr, ErrInvalidPercentInput)
}

func (c CommandTemplate) ExpandExecutable(ctx TokenContext, lookupEnv func(string) (string, bool)) (string, error) {
	if !c.IsValid() {
		return "", ErrInvalidOption
	}
	baseErr, allowed := ErrInvalidProxyRoute, allowedProxyCmdPercentTokens
	if c.isLocal {
		baseErr, allowed = ErrInvalidOption, allowedPathPercentTokens
	}
	if err := validateTokenContext(ctx, ErrInvalidPercentInput); err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	arg0, err := expandSingleCommandToken(c.tokens[0], ctx, allowed, false, lookupEnv, c.optionName, baseErr, ErrInvalidPercentInput)
	if err != nil {
		return "", err
	}
	if arg0 == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", c.optionName))
	}
	return arg0, nil
}
