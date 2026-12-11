// Package assetfmt 为 cmdasset 提供无状态的 CLI 参数解析、领域值构造与结果格式化辅助。
package assetfmt

import (
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func UnknownFlagErr(occ cliflag.Occurrence) error {
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
}

func LeafSpec(parent cliflag.CommandSpec, sub string) cliflag.CommandSpec {
	if leaf, ok := cliflag.FindSubcommand(parent, sub); ok {
		return leaf
	}
	return parent
}

func HostsLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Hosts(), sub) }

func HostsNodeLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.HostsNode(), sub) }

func HostsHostLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.HostsHost(), sub) }

func HostsIdentityLeafSpec(sub string) cliflag.CommandSpec {
	return LeafSpec(clispec.HostsIdentity(), sub)
}

func HostsProfileLeafSpec(sub string) cliflag.CommandSpec {
	return LeafSpec(clispec.HostsProfile(), sub)
}

func HostsProfilesLeafSpec(sub string) cliflag.CommandSpec {
	return HostsProfileLeafSpec(sub)
}

func ResolvePositionalOrFlagID(cmd string, pos []string, flagID string) (string, error) {
	hasFlag := strings.TrimSpace(flagID) != ""
	if len(pos) > 0 && hasFlag {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsIDArgConflict)
	}
	if len(pos) > 1 {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[1]))
	}
	if len(pos) == 1 {
		if trimmed := strings.TrimSpace(pos[0]); trimmed != "" {
			return trimmed, nil
		}
	}
	if hasFlag {
		return strings.TrimSpace(flagID), nil
	}
	return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", cmd), i18n.Str("flag", "--id"))
}

func VaultLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Vault(), sub) }

func ConfigLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Config(), sub) }

func ParseSpecFlags(
	spec cliflag.CommandSpec,
	args []string,
	allowPos bool,
	common *clikit.CommonFlags,
	apply func(occ cliflag.Occurrence) error,
) ([]string, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return nil, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return nil, hErr
		}
		*common = helpCommon
		return nil, nil
	}
	if err := replaySpecOccurrences(parsed.Occurrences, common, apply); err != nil {
		return nil, err
	}
	if !allowPos && len(parsed.Positionals) > 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return parsed.Positionals, nil
}

func replaySpecOccurrences(occs []cliflag.Occurrence, common *clikit.CommonFlags, apply func(cliflag.Occurrence) error) error {
	for _, occ := range occs {
		handled, err := clikit.ApplyCommonOccurrence(occ, common)
		if err != nil {
			return err
		}
		if handled {
			continue
		}
		if apply == nil {
			return UnknownFlagErr(occ)
		}
		if err := apply(occ); err != nil {
			return err
		}
	}
	return nil
}

type LeafParseResult struct {
	RT       *clikit.Runtime
	JSONOut  bool
	ExitCode int
	Handled  bool
}

func FinishLeafParse(
	rt *clikit.Runtime,
	spec cliflag.CommandSpec,
	args []string,
	common clikit.CommonFlags,
	parseErr error,
	helpText func(*i18n.Localizer) string,
) LeafParseResult {
	if parseErr != nil {
		errRT := rt
		if errRT != nil && errRT.PreScannedColor.IsNone() {
			if m := errRT.EffectiveColorForSpec(spec, args); m.IsValid() {
				errRT = errRT.WithCommon(clikit.CommonFlags{Color: algebraic.Some(m)})
			}
		}
		return LeafParseResult{
			RT:       errRT,
			ExitCode: errRT.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), parseErr),
			Handled:  true,
		}
	}
	nextRT := rt.WithCommon(common)
	if common.ShowHelp {
		if helpText != nil && nextRT != nil {
			_, _ = io.WriteString(nextRT.Stdout, helpText(nextRT.Loc()))
		}
		return LeafParseResult{RT: nextRT, ExitCode: clikit.ExitOK, Handled: true}
	}
	return LeafParseResult{RT: nextRT, JSONOut: nextRT.EffectiveJSONFromCommon(common)}
}

func ParseOptionalRevision(raw string) (algebraic.Option[engine.Revision], error) {
	revOpt, err := engine.ParseOptionalRevision(raw)
	if err != nil {
		return algebraic.None[engine.Revision](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--expected-revision"), i18n.BoundStr("value", raw))
	}
	return revOpt, nil
}

func ParseTagsCSV(flagName, raw string, dst *[]inventory.Tag) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldTag)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}

func ParseAliasesCSV(flagName, raw string, dst *[]inventory.Alias) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		a, err := inventory.ParseAlias(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldAlias)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, a)
	}
	return nil
}

func ParseSecretRefField(raw string) (ref secret.Ref, err error) {
	parsed, err := secret.ParseRef(raw)
	if err != nil {
		return ref, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldSecretRef)), i18n.BoundStr("value", raw))
	}
	return parsed, nil
}

func ParseSecretRefList(raws []string) ([]secret.Ref, error) {
	out := make([]secret.Ref, 0, len(raws))
	for _, raw := range raws {
		ref, err := ParseSecretRefField(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

func ParseTargetRefOrStore(refRaw, storeRaw string) (ref secret.Ref, store string, err error) {
	trimmedRef, trimmedStore := strings.TrimSpace(refRaw), strings.TrimSpace(storeRaw)
	if (trimmedRef == "") == (trimmedStore == "") {
		return ref, "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIExactlyOneFlagRequired, i18n.Str("flag_a", "--ref/--new-ref"), i18n.Str("flag_b", "--store"))
	}
	if trimmedRef != "" {
		parsed, pErr := ParseSecretRefField(trimmedRef)
		if pErr != nil {
			return ref, "", pErr
		}
		return parsed, "", nil
	}
	return ref, trimmedStore, nil
}

func NewVaultSecretPrompt(titleID, bodyID domi18n.MessageID, subject string) (engine.SecretPromptRequest, error) {
	titleMsg := i18n.NewMessage(titleID)
	bodyMsg := i18n.NewMessage(bodyID)
	return engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      subject,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}
