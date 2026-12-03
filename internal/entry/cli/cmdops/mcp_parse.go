package cmdops

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type mcpArgs struct {
	common    clikit.CommonFlags
	overrides mcpcmd.LaunchOptions
	resolved  mcpcmd.ResolvedLaunchOptions
}

func parseMCPArgs(args []string) (mcpArgs, error) {
	var out mcpArgs
	rest := args
	if len(rest) > 0 && rest[0] == "serve" {
		rest = rest[1:]
	}
	cur := clikit.NewFlagCursor(rest)
	for cur.HasNext() {
		if err := parseMCPToken(cur, &out); err != nil {
			return mcpArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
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

func parseMCPToken(cur *clikit.FlagCursor, out *mcpArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	if tok == "-h" {
		out.common.ShowHelp = true
		return nil
	}
	return parseMCPLongFlag(cur, tok, out)
}

func parseMCPLongFlag(cur *clikit.FlagCursor, rawTok string, out *mcpArgs) error {
	name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(rawTok)
	if !isLong {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", rawTok))
	}
	if handled, err := applyMCPBoolFlag(name, inlineVal, hasEq, &out.overrides); handled || err != nil {
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	if handled, err := applyMCPEndpointOrAuthFlag(name, val, &out.overrides); handled || err != nil {
		return err
	}
	return applyMCPLimitFlag(name, val, rawTok, &out.overrides)
}

func applyMCPBoolFlag(name, inlineVal string, hasEq bool, o *mcpcmd.LaunchOptions) (bool, error) {
	switch name {
	case "allow-non-loopback":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil {
			o.AllowNonLoopbackHTTP = algebraic.Some(v)
		}
		return true, err
	case "prune-superseded-journals":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil {
			o.PruneSupersededJournals = algebraic.Some(v)
		}
		return true, err
	case "fail-on-corrupt-journal":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil {
			o.FailOnCorruptJournal = algebraic.Some(v)
		}
		return true, err
	default:
		return false, nil
	}
}

func applyMCPEndpointOrAuthFlag(name, val string, o *mcpcmd.LaunchOptions) (bool, error) {
	switch name {
	case "transport":
		tk, err := mcpcmd.ParseTransportKind(val)
		if err != nil {
			return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--transport"), i18n.Str("allowed", "stdio|http"), i18n.BoundStr("value", val))
		}
		o.Transport = algebraic.Some(tk)
		return true, nil
	case "listen":
		o.ListenAddr = algebraic.Some(strings.TrimSpace(val))
		return true, nil
	case "public-url":
		o.PublicURL = algebraic.Some(strings.TrimSpace(val))
		return true, nil
	case "token-ref":
		ref, err := secret.ParseRef(val)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--token-ref"), i18n.BoundStr("value", val))
		}
		o.Auth.TokenRef = algebraic.Some(ref)
		return true, nil
	case "token-file":
		o.Auth.TokenFile = algebraic.Some(strings.TrimSpace(val))
		return true, nil
	case "token-env":
		o.Auth.TokenEnv = algebraic.Some(strings.TrimSpace(val))
		return true, nil
	case "transfer-root":
		d, err := pathalg.ParseLocalDir(val)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--transfer-root"), i18n.BoundStr("value", val))
		}
		o.TransferRoot = algebraic.Some(d)
		return true, nil
	case "artifact-root":
		d, err := pathalg.ParseLocalDir(val)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--artifact-root"), i18n.BoundStr("value", val))
		}
		o.ArtifactRoot = algebraic.Some(d)
		return true, nil
	case "allowed-origin":
		return true, appendOptionalCSVAllowlist("--allowed-origin", val, &o.HTTPAllowedOrigins, &o.HTTPAllowedOriginsSet)
	case "allowed-host":
		return true, appendOptionalCSVAllowlist("--allowed-host", val, &o.HTTPAllowedHosts, &o.HTTPAllowedHostsSet)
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

func applyMCPLimitFlag(name, val, rawTok string, o *mcpcmd.LaunchOptions) error {
	switch name {
	case "header-timeout":
		d, err := clikit.ParsePositiveDuration("--header-timeout", val)
		if err == nil {
			o.HTTPReadHeaderTimeout = algebraic.Some(d)
		}
		return err
	case "shutdown-timeout":
		d, err := clikit.ParsePositiveDuration("--shutdown-timeout", val)
		if err == nil {
			o.HTTPShutdownTimeout = algebraic.Some(d)
		}
		return err
	case "max-sessions":
		v, err := clikit.ParsePositiveInt("--max-sessions", val)
		if err == nil {
			o.MaxHTTPSessions = algebraic.Some(v)
		}
		return err
	case "max-tracked-handles":
		v, err := clikit.ParsePositiveInt("--max-tracked-handles", val)
		if err == nil {
			o.MaxTrackedHandles = algebraic.Some(v)
		}
		return err
	case "max-message-bytes":
		v, err := clikit.ParsePositiveInt64("--max-message-bytes", val)
		if err == nil {
			o.MaxMessageBytes = algebraic.Some(v)
		}
		return err
	case "http-chunk-size":
		v, err := clikit.ParsePositiveInt64("--http-chunk-size", val)
		if err == nil {
			o.HTTPChunkSize = algebraic.Some(v)
		}
		return err
	case "max-auth-concurrency":
		v, err := clikit.ParsePositiveInt("--max-auth-concurrency", val)
		if err == nil {
			o.MaxAuthConcurrency = algebraic.Some(v)
		}
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
}
