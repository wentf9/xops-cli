package cmdops

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type mcpArgs struct {
	common    clikit.CommonFlags
	overrides mcpcmd.LaunchOptions
	resolved  mcpcmd.ResolvedLaunchOptions
}

// parseMCPArgs 委托 clispec.MCP() 与 cliflag.Parse 解析 `xops mcp [serve]` 参数
// （依托 OptionalSubcommand 单次跃迁识别可选 `serve` 子命令并继承全部父标志，R-M1）；
// 命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon 收口 `--lang`/`--json`（R-N7）。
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
	resolved, err := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, out.overrides)
	if err != nil {
		return mcpArgs{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	out.resolved = resolved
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

func applyMCPOccurrence(occ cliflag.Occurrence, out *mcpArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if applyMCPBoolOccurrence(occ, &out.overrides) {
		return nil
	}
	if handled, err := applyMCPEndpointOrAuthOccurrence(occ, &out.overrides); handled || err != nil {
		return err
	}
	return applyMCPLimitOccurrence(occ, &out.overrides)
}

func applyMCPBoolOccurrence(occ cliflag.Occurrence, o *mcpcmd.LaunchOptions) bool {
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
	default:
		return false
	}
}

func applyMCPEndpointOrAuthOccurrence(occ cliflag.Occurrence, o *mcpcmd.LaunchOptions) (bool, error) {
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
	case "transfer-root":
		d, err := pathalg.ParseLocalDir(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--transfer-root"), i18n.BoundStr("value", occ.Value))
		}
		o.TransferRoot = algebraic.Some(d)
		return true, nil
	case "artifact-root":
		d, err := pathalg.ParseLocalDir(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--artifact-root"), i18n.BoundStr("value", occ.Value))
		}
		o.ArtifactRoot = algebraic.Some(d)
		return true, nil
	case "allowed-origin":
		return true, appendOptionalCSVAllowlist("--allowed-origin", occ.Value, &o.HTTPAllowedOrigins, &o.HTTPAllowedOriginsSet)
	case "allowed-host":
		return true, appendOptionalCSVAllowlist("--allowed-host", occ.Value, &o.HTTPAllowedHosts, &o.HTTPAllowedHostsSet)
	default:
		return false, nil
	}
}

// appendOptionalCSVAllowlist 解析可显式置空（仅精确空串 "" 用于清空 YAML 白名单）的严格 CSV 白名单标志；
// 任意非空输入（含纯空白、纯逗号或空项如 "a,,b"）一律经 clikit.ParseNonEmptyCSV 失败关闭拒绝。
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
