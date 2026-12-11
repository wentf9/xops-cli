package cliflag

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

//xops:failclosed
type FlagKind uint8

const (
	FlagKindInvalid FlagKind = iota
	FlagBool
	FlagCount
	FlagValue
)

func (k FlagKind) IsValid() bool {
	return k == FlagBool || k == FlagCount || k == FlagValue
}

func (k FlagKind) String() string {
	switch k {
	case FlagBool:
		return "bool"
	case FlagCount:
		return "count"
	case FlagValue:
		return "value"
	default:
		return "invalid"
	}
}

//xops:failclosed
type FlagRole uint8

const (
	FlagRoleNone FlagRole = iota
	FlagRoleInclusionSelector
	FlagRoleExclusionSelector
	FlagRoleScriptMode
)

func (r FlagRole) IsValid() bool {
	return r <= FlagRoleScriptMode
}

func (r FlagRole) String() string {
	switch r {
	case FlagRoleNone:
		return "none"
	case FlagRoleInclusionSelector:
		return "inclusion_selector"
	case FlagRoleExclusionSelector:
		return "exclusion_selector"
	case FlagRoleScriptMode:
		return "script_mode"
	default:
		return "invalid"
	}
}

//xops:failclosed
type StopPolicy uint8

const (
	StopPolicyInvalid StopPolicy = iota
	StopAtDash
	StopAtFirstPositional
	StopAfterTargetBeforeCommand
	StopExecAware
)

func (p StopPolicy) IsValid() bool {
	return p >= StopAtDash && p <= StopExecAware
}

func (p StopPolicy) String() string {
	switch p {
	case StopAtDash:
		return "stop_at_dash"
	case StopAtFirstPositional:
		return "stop_at_first_positional"
	case StopAfterTargetBeforeCommand:
		return "stop_after_target_before_command"
	case StopExecAware:
		return "stop_exec_aware"
	default:
		return "invalid"
	}
}

type FlagDef struct {
	ID        string
	Long      string
	Aliases   []string
	Shorts    []byte
	Kind      FlagKind
	Role      FlagRole
	NoValueEq bool
}

type CommonFlagsMode uint8

const (
	CommonFlagsNone CommonFlagsMode = iota
	CommonFlagsFull
	CommonFlagsHelpOnly
)

func (m CommonFlagsMode) IsValid() bool {
	return m <= CommonFlagsHelpOnly
}

func (m CommonFlagsMode) String() string {
	switch m {
	case CommonFlagsNone:
		return "none"
	case CommonFlagsFull:
		return "full"
	case CommonFlagsHelpOnly:
		return "help_only"
	default:
		return "invalid"
	}
}

type CommandSpec struct {
	Name               string
	Aliases            []string
	StopPolicy         StopPolicy
	CommonFlags        CommonFlagsMode
	DisableHelpShort   bool
	StopOnUnknownFlag  bool
	OptionalSubcommand bool
	Flags              []FlagDef
	Subcommands        []CommandSpec
}

type Occurrence struct {
	ID      string
	RawFlag string
	IsShort bool
	Short   byte
	Value   string
	BoolVal bool
	HasEq   bool
}

type Parsed struct {
	Subcommand  string
	ShowHelp    bool
	Occurrences []Occurrence
	Positionals []string
	AfterDash   []string
	PassThrough []string
	DashPos     algebraic.Option[int]
}

type PreScanResult struct {
	Locale        algebraic.Option[domi18n.Locale]
	LocaleInvalid bool
	JSON          bool
	JSONExplicit  algebraic.Option[bool]
	Color         algebraic.Option[termstyle.Mode]
}

func EffectiveFlags(spec CommandSpec) []FlagDef {
	var extra []FlagDef
	switch spec.CommonFlags {
	case CommonFlagsFull:
		extra = CommonFlagDefs()
	case CommonFlagsHelpOnly:
		extra = HelpOnlyCommonFlagDefs()
	}
	out := make([]FlagDef, 0, len(extra)+len(spec.Flags))
	out = append(out, extra...)
	out = append(out, spec.Flags...)
	return out
}

func MaterializeOptionalSubcommand(parent, child CommandSpec) CommandSpec {
	out := child
	if out.CommonFlags == CommonFlagsNone {
		out.CommonFlags = parent.CommonFlags
	}
	out.DisableHelpShort = parent.DisableHelpShort || child.DisableHelpShort
	out.StopOnUnknownFlag = parent.StopOnUnknownFlag || child.StopOnUnknownFlag
	out.OptionalSubcommand = false
	out.Flags = ConcatFlags(parent.Flags, child.Flags)
	return out
}

func FindSubcommand(spec CommandSpec, token string) (CommandSpec, bool) {
	if token == "" {
		return CommandSpec{}, false
	}
	for _, sub := range spec.Subcommands {
		if sub.Name == token || slices.Contains(sub.Aliases, token) {
			return sub, true
		}
	}
	return CommandSpec{}, false
}

func ValidateSpec(spec CommandSpec) error {
	return validateCommandNode(spec, nil)
}

func validateCommandNode(spec CommandSpec, inherited *flagIndex) error {
	if err := validateCommandHeader(spec); err != nil {
		return err
	}
	idx := cloneFlagIndex(inherited)
	for _, def := range EffectiveFlags(spec) {
		if err := validateAndInsertFlag(idx, def); err != nil {
			return err
		}
	}
	return validateSubcommands(spec, idx)
}

func validateCommandHeader(spec CommandSpec) error {
	if !validateCommandWord(spec.Name) {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "command_name"), domi18n.BoundStr("value", spec.Name))
	}
	if !spec.StopPolicy.IsValid() {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "stop_policy"), domi18n.BoundStr("value", spec.StopPolicy.String()))
	}
	if !spec.CommonFlags.IsValid() {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "common_flags"), domi18n.BoundStr("value", spec.CommonFlags.String()))
	}
	seen := map[string]bool{spec.Name: true}
	for _, alias := range spec.Aliases {
		if !validateCommandWord(alias) {
			return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "command_alias"), domi18n.BoundStr("value", alias))
		}
		if seen[alias] {
			return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "command_alias"), domi18n.BoundStr("value", alias))
		}
		seen[alias] = true
	}
	return nil
}

func validateSubcommands(spec CommandSpec, idx *flagIndex) error {
	seenNames := make(map[string]bool, len(spec.Subcommands))
	var childInherited *flagIndex
	if spec.OptionalSubcommand {
		childInherited = idx
	}
	for _, sub := range spec.Subcommands {
		if spec.OptionalSubcommand && (len(sub.Subcommands) > 0 || sub.OptionalSubcommand) {
			return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "optional_subcommand_nested"))
		}
		if err := registerSubcommandNames(seenNames, sub); err != nil {
			return err
		}
		if err := validateCommandNode(sub, childInherited); err != nil {
			return err
		}
	}
	return nil
}

func registerSubcommandNames(seen map[string]bool, sub CommandSpec) error {
	if seen[sub.Name] {
		return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "subcommand"), domi18n.BoundStr("value", sub.Name))
	}
	seen[sub.Name] = true
	for _, alias := range sub.Aliases {
		if seen[alias] {
			return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "subcommand"), domi18n.BoundStr("value", alias))
		}
		seen[alias] = true
	}
	return nil
}
