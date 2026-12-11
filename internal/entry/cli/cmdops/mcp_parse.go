package cmdops

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type mcpArgs struct {
	common                clikit.CommonFlags
	overrides             mcpcmd.LaunchOptions
	transferRootRaw       algebraic.Option[string]
	artifactRootRaw       algebraic.Option[string]
	unlockVault           bool
	unlockStores          []string
	unlockPassphraseStdin bool
	unlockPassphraseEnv   string
}

func parseMCPArgs(args []string) (mcpArgs, error) {
	spec := clispec.MCP()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return mcpArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return mcpArgs{}, hErr
		}
		return mcpArgs{common: helpCommon}, nil
	}
	var out mcpArgs
	for _, occ := range parsed.Occurrences {
		if err := applyMCPOccurrence(occ, &out); err != nil {
			return mcpArgs{}, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return mcpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	if err := validateMCPTokenSourceExclusivity(out.overrides.Auth); err != nil {
		return mcpArgs{}, err
	}
	if err := validateMCPUnlockOptions(out); err != nil {
		return mcpArgs{}, err
	}
	if _, err := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, out.overrides); err != nil {
		return mcpArgs{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return out, nil
}

func validateMCPTokenSourceExclusivity(auth mcpcmd.AuthSource) error {
	count := 0
	if auth.TokenRef.IsSome() {
		count++
	}
	if auth.TokenFile.IsSome() {
		count++
	}
	if auth.TokenEnv.IsSome() {
		count++
	}
	if count > 1 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMCPTokenSourcesExclusive)
	}
	return nil
}

func validateMCPUnlockOptions(out mcpArgs) error {
	if out.unlockPassphraseStdin && out.unlockPassphraseEnv != "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMCPUnlockSourcesExclusive)
	}
	if out.unlockPassphraseStdin && out.overrides.Transport.OrElse(mcpcmd.TransportInvalid) == mcpcmd.TransportStdio {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMCPUnlockStdinForbidsStdio)
	}
	return nil
}

func applyMCPOccurrence(occ cliflag.Occurrence, out *mcpArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if applyMCPBoolOccurrence(occ, out) {
		return nil
	}
	if handled, err := applyMCPEndpointOrAuthOccurrence(occ, out); handled || err != nil {
		return err
	}
	return applyMCPLimitOccurrence(occ, &out.overrides)
}

func applyMCPBoolOccurrence(occ cliflag.Occurrence, out *mcpArgs) bool {
	o := &out.overrides
	switch occ.ID {
	case "allow-non-loopback":
		o.AllowNonLoopbackHTTP = algebraic.Some(occ.BoolVal)
		return true
	case "prune-superseded-journals":
		o.PruneSupersededJournals = algebraic.Some(occ.BoolVal)
		return true
	case "fail-on-corrupt-journal":
		o.FailOnCorruptJournal = algebraic.Some(occ.BoolVal)
		return true
	case "unlock-vault":
		out.unlockVault = occ.BoolVal
		return true
	case "unlock-passphrase-stdin":
		out.unlockPassphraseStdin = occ.BoolVal
		return true
	default:
		return false
	}
}

func applyMCPEndpointOrAuthOccurrence(occ cliflag.Occurrence, out *mcpArgs) (bool, error) {
	o := &out.overrides
	switch occ.ID {
	case "transport":
		tk, err := mcpcmd.ParseTransportKind(occ.Value)
		if err != nil {
			return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--transport"), i18n.Str("allowed", "stdio|http"), i18n.BoundStr("value", occ.Value))
		}
		o.Transport = algebraic.Some(tk)
		return true, nil
	case "listen":
		o.ListenAddr = algebraic.Some(strings.TrimSpace(occ.Value))
		return true, nil
	case "public-url":
		o.PublicURL = algebraic.Some(strings.TrimSpace(occ.Value))
		return true, nil
	case "token-ref":
		ref, err := secret.ParseRef(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--token-ref"), i18n.BoundStr("value", occ.Value))
		}
		o.Auth.TokenRef = algebraic.Some(ref)
		return true, nil
	case "token-file":
		o.Auth.TokenFile = algebraic.Some(strings.TrimSpace(occ.Value))
		return true, nil
	case "token-env":
		o.Auth.TokenEnv = algebraic.Some(strings.TrimSpace(occ.Value))
		return true, nil
	case "unlock-store":
		return true, appendUnlockStores(occ.Value, &out.unlockStores)
	case "unlock-passphrase-env":
		envName, err := validateMCPEnvVarFlag("--unlock-passphrase-env", occ.Value)
		if err != nil {
			return true, err
		}
		out.unlockPassphraseEnv = envName
		return true, nil
	case "transfer-root":
		raw, err := validateRawMCPRootFlag("--transfer-root", occ.Value)
		if err != nil {
			return true, err
		}
		out.transferRootRaw = algebraic.Some(raw)
		return true, nil
	case "artifact-root":
		raw, err := validateRawMCPRootFlag("--artifact-root", occ.Value)
		if err != nil {
			return true, err
		}
		out.artifactRootRaw = algebraic.Some(raw)
		return true, nil
	case "allowed-origin":
		return true, appendOptionalCSVAllowlist("--allowed-origin", occ.Value, &o.HTTPAllowedOrigins, &o.HTTPAllowedOriginsSet)
	case "allowed-host":
		return true, appendOptionalCSVAllowlist("--allowed-host", occ.Value, &o.HTTPAllowedHosts, &o.HTTPAllowedHostsSet)
	case "tools":
		return true, appendMCPTools(occ.Value, &o.EnabledTools, &o.EnabledToolsSet)
	default:
		return false, nil
	}
}

func validateRawMCPRootFlag(flagName, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || security.HasForbiddenStrictText(raw) {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flagName), i18n.BoundStr("value", raw))
	}
	return trimmed, nil
}

func validateMCPEnvVarFlag(flagName, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if security.HasForbiddenStrictText(raw) || !security.IsValidEnvVarName(trimmed) {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flagName), i18n.BoundStr("value", raw))
	}
	return trimmed, nil
}

func appendUnlockStores(raw string, dst *[]string) error {
	if security.HasForbiddenStrictText(raw) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--unlock-store"), i18n.BoundStr("value", raw))
	}
	items, err := clikit.ParseNonEmptyCSV("--unlock-store", raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		if security.HasForbiddenStrictText(item) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--unlock-store"), i18n.BoundStr("value", raw))
		}
		if !slices.Contains(*dst, item) {
			*dst = append(*dst, item)
		}
	}
	return nil
}

func appendOptionalCSVAllowlist(flagName, val string, dst *[]string, setFlag *bool) error {
	if val == "" {
		*dst = nil
		*setFlag = true
		return nil
	}
	items, err := clikit.ParseNonEmptyCSV(flagName, val)
	if err != nil {
		return err
	}
	*dst = append(*dst, items...)
	*setFlag = true
	return nil
}

func appendMCPTools(raw string, dst *[]string, setFlag *bool) error {
	if security.HasForbiddenStrictText(raw) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--tools"), i18n.BoundStr("value", raw))
	}
	items, err := clikit.ParseNonEmptyCSV("--tools", raw)
	if err != nil {
		return err
	}
	if _, err := engine.ResolveMCPEnabledTools(items); err != nil {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--tools"), i18n.BoundStr("value", raw))
	}
	*dst = append(*dst, items...)
	*setFlag = true
	return nil
}

func applyMCPLimitOccurrence(occ cliflag.Occurrence, o *mcpcmd.LaunchOptions) error {
	switch occ.ID {
	case "header-timeout":
		d, err := clikit.ParsePositiveDuration("--header-timeout", occ.Value)
		if err == nil {
			o.HTTPReadHeaderTimeout = algebraic.Some(d)
		}
		return err
	case "shutdown-timeout":
		d, err := clikit.ParsePositiveDuration("--shutdown-timeout", occ.Value)
		if err == nil {
			o.HTTPShutdownTimeout = algebraic.Some(d)
		}
		return err
	case "max-sessions":
		v, err := clikit.ParsePositiveInt("--max-sessions", occ.Value)
		if err == nil {
			o.MaxHTTPSessions = algebraic.Some(v)
		}
		return err
	case "max-tracked-handles":
		v, err := clikit.ParsePositiveInt("--max-tracked-handles", occ.Value)
		if err == nil {
			o.MaxTrackedHandles = algebraic.Some(v)
		}
		return err
	case "max-message-bytes":
		v, err := clikit.ParsePositiveInt64("--max-message-bytes", occ.Value)
		if err == nil {
			o.MaxMessageBytes = algebraic.Some(v)
		}
		return err
	case "http-chunk-size":
		v, err := clikit.ParsePositiveInt64("--http-chunk-size", occ.Value)
		if err == nil {
			o.HTTPChunkSize = algebraic.Some(v)
		}
		return err
	case "max-auth-concurrency":
		v, err := clikit.ParsePositiveInt("--max-auth-concurrency", occ.Value)
		if err == nil {
			o.MaxAuthConcurrency = algebraic.Some(v)
		}
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}
