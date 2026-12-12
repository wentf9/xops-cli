package engineutil

import (
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/ports"
)

func MapMCPError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, mcpruntime.ErrInvalidConfig) && !errors.Is(err, ErrInvalidConfig) {
		err = domi18n.WrapSentinel(ErrInvalidConfig, err, mcpruntime.ErrInvalidConfig)
	}
	return MapEngineError(err)
}

func ForwardBindOptionsFromPolicy(pol option.EffectivePolicy) (ports.ForwardBindOptions, error) {
	if !pol.IsValid() {
		return algebraic.Zero[ports.ForwardBindOptions](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "EffectivePolicy"))
	}
	return MapRes(ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          pol.GatewayPorts(),
		StreamLocalBindUnlink: algebraic.Some(pol.StreamLocalBindUnlink()),
		StreamLocalBindMask:   algebraic.Some(pol.StreamLocalBindMask()),
		AddressFamily:         pol.AddressFamily(),
	}))
}

func MirrorForwardAgentIntoCLI(
	hasPreResolved bool,
	cliOpts option.OptionLayer,
	reqFA algebraic.Option[option.ForwardAgentSpec],
) option.OptionLayer {
	if hasPreResolved || !cliOpts.ForwardAgentSpec().IsNone() {
		return cliOpts
	}
	if fa, ok := reqFA.Get(); ok && fa.IsValid() {
		return cliOpts.WithForwardAgentSpec(fa)
	}
	return cliOpts
}

func ResolveSessionAgentOverrides(
	pol option.EffectivePolicy,
	reqFA algebraic.Option[option.ForwardAgentSpec],
	reqIA algebraic.Option[option.IdentityAgentSpec],
) (algebraic.Option[option.ForwardAgentSpec], algebraic.Option[option.IdentityAgentSpec]) {
	fa, ia := reqFA, reqIA
	if fa.IsNone() && pol.IsValid() {
		if pfa := pol.ForwardAgentSpec(); pfa.IsValid() {
			fa = algebraic.Some(pfa)
		}
	}
	if ia.IsNone() && pol.IsValid() {
		ia = pol.IdentityAgent()
	}
	return fa, ia
}

func MirrorForwardX11IntoCLI(
	hasPreResolved bool,
	cliOpts option.OptionLayer,
	reqFX11 algebraic.Option[bool],
	reqFX11Trusted algebraic.Option[bool],
	reqTimeout algebraic.Option[algebraic.Duration],
	reqXAuth algebraic.Option[option.XAuthLocationSpec],
) option.OptionLayer {
	if hasPreResolved {
		return cliOpts
	}
	if cliOpts.ForwardX11().IsNone() {
		if v, ok := reqFX11.Get(); ok {
			cliOpts = cliOpts.WithForwardX11(v)
		}
	}
	if cliOpts.ForwardX11Trusted().IsNone() {
		if v, ok := reqFX11Trusted.Get(); ok {
			cliOpts = cliOpts.WithForwardX11Trusted(v)
		}
	}
	if cliOpts.ForwardX11Timeout().IsNone() {
		if d, ok := reqTimeout.Get(); ok && option.IsValidForwardX11Timeout(d) {
			cliOpts = cliOpts.WithForwardX11Timeout(d)
		}
	}
	if cliOpts.XAuthLocation().IsNone() {
		if xl, ok := reqXAuth.Get(); ok && xl.IsValid() {
			cliOpts = cliOpts.WithXAuthLocation(xl)
		}
	}
	return cliOpts
}

func ResolveSessionX11Overrides(
	pol option.EffectivePolicy,
	reqFX11 algebraic.Option[bool],
	reqFX11Trusted algebraic.Option[bool],
	reqTimeout algebraic.Option[algebraic.Duration],
	reqXAuth algebraic.Option[option.XAuthLocationSpec],
) (
	algebraic.Option[bool],
	algebraic.Option[bool],
	algebraic.Option[algebraic.Duration],
	algebraic.Option[option.XAuthLocationSpec],
) {
	fx11, fx11Tr, fx11To, xauth := reqFX11, reqFX11Trusted, reqTimeout, reqXAuth
	if !pol.IsValid() {
		return fx11, fx11Tr, fx11To, xauth
	}
	if fx11.IsNone() {
		fx11 = algebraic.Some(pol.ForwardX11())
	}
	if fx11Tr.IsNone() {
		fx11Tr = algebraic.Some(pol.ForwardX11Trusted())
	}
	if fx11To.IsNone() {
		fx11To = algebraic.Some(pol.ForwardX11Timeout())
	}
	if xauth.IsNone() {
		xauth = pol.XAuthLocation()
	}
	return fx11, fx11Tr, fx11To, xauth
}

func ResolveOptionalPosDuration(opt algebraic.Option[algebraic.Duration], field string) (time.Duration, error) {
	d, ok := opt.Get()
	if !ok {
		return 0, nil
	}
	if !d.IsPositive() {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", field))
	}
	return d.Std(), nil
}
