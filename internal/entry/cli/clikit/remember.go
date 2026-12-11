package clikit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type RememberFlags struct {
	Enabled  bool
	Disabled bool
	AliasSet bool
	AliasRaw string
	NodeID   algebraic.Option[inventory.NodeID]
}

type RememberCallSpec struct {
	Mode                algebraic.Option[engine.RememberPromptedMode]
	AllowNonInteractive bool
	Alias               string
}

func (s RememberCallSpec) CallOptions() engine.CallOptions {
	return engine.CallOptions{
		RememberMode:                s.Mode,
		RememberAllowNonInteractive: s.AllowNonInteractive,
		RememberAlias:               s.Alias,
	}
}

func (s RememberCallSpec) ApplyToCallOptions(dst *engine.CallOptions) {
	if dst == nil {
		return
	}
	dst.RememberMode = s.Mode
	dst.RememberAllowNonInteractive = s.AllowNonInteractive
	dst.RememberAlias = s.Alias
}

func ApplyRememberOccurrence(occ cliflag.Occurrence, dst *RememberFlags) bool {
	if dst == nil {
		return false
	}
	switch occ.ID {
	case "remember":
		dst.Enabled = occ.BoolVal
		return true
	case "no-remember":
		dst.Disabled = occ.BoolVal
		return true
	case "alias":
		dst.AliasSet = true
		dst.AliasRaw = strings.TrimSpace(occ.Value)
		return true
	default:
		return false
	}
}

func FinalizeRememberFlags(in RememberFlags) (RememberFlags, error) {
	if in.Disabled {
		if in.Enabled || in.AliasSet || in.AliasRaw != "" {
			return RememberFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", "--no-remember"))
		}
		return in, nil
	}
	if !in.Enabled {
		if in.AliasSet || in.AliasRaw != "" {
			return RememberFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIRememberAliasRequiresFlag)
		}
		return in, nil
	}
	if in.AliasSet || in.AliasRaw != "" {
		id, err := inventory.ParseNodeID(in.AliasRaw)
		if err != nil {
			return RememberFlags{}, i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--alias"), i18n.BoundStr("value", in.AliasRaw))
		}
		in.NodeID = algebraic.Some(id)
	}
	return in, nil
}

func RememberCallOptions(flags RememberFlags) RememberCallSpec {
	if flags.Enabled {
		alias := flags.AliasRaw
		if id, ok := flags.NodeID.Get(); ok {
			alias = id.String()
		}
		return RememberCallSpec{
			Mode:                algebraic.Some(engine.RememberAlways),
			AllowNonInteractive: true,
			Alias:               alias,
		}
	}
	if flags.Disabled {
		return RememberCallSpec{Mode: algebraic.Some(engine.RememberNever)}
	}
	return RememberCallSpec{}
}

func RememberCallOptionsForRuntime(rt *Runtime, flags RememberFlags) RememberCallSpec {
	if flags.Enabled || flags.Disabled {
		return RememberCallOptions(flags)
	}
	if rt == nil || !rt.InteractiveRememberActive() {
		return RememberCallSpec{Mode: algebraic.Some(engine.RememberNever)}
	}
	return RememberCallSpec{}
}
