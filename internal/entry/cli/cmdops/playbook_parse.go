package cmdops

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type playbookArgs struct {
	sub             string
	common          clikit.CommonFlags
	cliOpts         option.OptionLayer
	filePath        string
	symlinkPolicy   pathalg.SymlinkPolicy
	targets         []string
	concurrency     int
	timeout         algebraic.Option[algebraic.Duration]
	extraVars       map[string]string
	scopedRoot      algebraic.Option[pathalg.LocalDir]
	dialect         algebraic.Option[execution.LaunchDialect]
	interpreter     execution.Interpreter
	loginMode       execution.LoginMode
	privMethodRaw   string
	privNonInteract bool
	privPromptPat   string
	privUserRaw     string
	privPassRef     algebraic.Option[secret.Ref]
	promptPrivPass  bool
}

func parsePlaybookArgs(sub string, args []string) (playbookArgs, error) {
	out := playbookArgs{
		sub:           sub,
		cliOpts:       option.UnsetOptionLayer(),
		symlinkPolicy: pathalg.SymlinkReject,
		extraVars:     map[string]string{},
	}
	if out.sub != "run" && out.sub != "validate" {
		return playbookArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "playbook"), i18n.BoundStr("sub", out.sub))
	}
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() {
		if err := parsePlaybookToken(cur, &out); err != nil {
			return playbookArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
	}
	if err := out.cliOpts.Validate(); err != nil {
		return playbookArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func parsePlaybookToken(cur *clikit.FlagCursor, out *playbookArgs) error {
	tok := cur.Peek()
	if tok == "-h" || tok == "--help" {
		out.common.ShowHelp = true
		return nil
	}
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		if out.filePath == "" {
			out.filePath = cur.Next()
			return nil
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", tok))
	}
	return parsePlaybookFlag(cur, out)
}

func parsePlaybookFlag(cur *clikit.FlagCursor, out *playbookArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		return parsePlaybookLongFlag(cur, out)
	}
	tok := cur.Next()
	return parsePlaybookShortCluster(cur, tok[1:], out)
}

func parsePlaybookShortCluster(cur *clikit.FlagCursor, cluster string, out *playbookArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		if ch == 'h' {
			if cluster[i+1:] != "" {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", cluster))
			}
			out.common.ShowHelp = true
			return nil
		}
		handled, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], &out.cliOpts, &out.common.ConfigFile)
		if err != nil {
			return err
		}
		if handled {
			if consumedRest {
				return nil
			}
			continue
		}
		r, _ := utf8.DecodeRuneInString(cluster[i:])
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
	}
	return nil
}

func parsePlaybookLongFlag(cur *clikit.FlagCursor, out *playbookArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	if handled, err := applyPlaybookBoolFlag(name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyPlaybookLongValue(name, val, tok, out)
}

func applyPlaybookBoolFlag(name, inlineVal string, hasEq bool, out *playbookArgs) (bool, error) {
	switch name {
	case "stdin":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.filePath = "-"
		}
		return true, err
	case "privilege-non-interactive":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.privNonInteract = v
		return true, err
	case "prompt-privilege-password":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.promptPrivPass = v
		return true, err
	default:
		return false, nil
	}
}

func applyPlaybookLongValue(name, val, rawTok string, out *playbookArgs) error {
	if handled, err := applyPlaybookCoreValue(name, val, out); handled || err != nil {
		return err
	}
	return applyPlaybookExecOrPrivValue(name, val, rawTok, out)
}

func applyPlaybookCoreValue(name, val string, out *playbookArgs) (bool, error) {
	switch name {
	case "file":
		out.filePath = val
		return true, nil
	case "target", "targets":
		items, err := clikit.ParseNonEmptyCSV("--"+name, val)
		if err != nil {
			return true, err
		}
		out.targets = append(out.targets, items...)
		return true, nil
	case "concurrency":
		v, err := clikit.ParsePositiveInt("--concurrency", val)
		out.concurrency = v
		return true, err
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", val)
		if err == nil {
			out.timeout = algebraic.Some(d)
		}
		return true, err
	case "var":
		k, v, err := clikit.ParseKeyValue("--var", val)
		if err == nil {
			out.extraVars[k] = v
		}
		return true, err
	case "scoped-root":
		d, err := pathalg.ParseLocalDir(val)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--scoped-root"), i18n.BoundStr("value", val))
		}
		out.scopedRoot = algebraic.Some(d)
		return true, nil
	case "symlink-policy":
		p, err := pathalg.ParseSymlinkPolicy(val)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", val))
		}
		out.symlinkPolicy = p
		return true, nil
	default:
		return false, nil
	}
}

func applyPlaybookExecOrPrivValue(name, val, rawTok string, out *playbookArgs) error {
	switch name {
	case "dialect":
		d, err := execution.ParseLaunchDialect(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", val))
		}
		out.dialect = algebraic.Some(d)
	case "interpreter":
		interp, err := execution.ParseInterpreter(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", val))
		}
		out.interpreter = interp
	case "login":
		lm, err := execution.ParseLoginMode(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", val))
		}
		out.loginMode = lm
	case "privilege":
		out.privMethodRaw = val
	case "privilege-prompt-pattern":
		out.privPromptPat = val
	case "privilege-user":
		out.privUserRaw = val
	case "privilege-password-ref":
		ref, err := secret.ParseRef(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-password-ref"), i18n.BoundStr("value", val))
		}
		out.privPassRef = algebraic.Some(ref)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildPlaybookDefaultProfile(parsed playbookArgs) (algebraic.Option[execution.LaunchProfile], error) {
	return clikit.BuildOptionalLaunchProfile(parsed.dialect, parsed.interpreter, parsed.loginMode)
}

func buildPlaybookPrivilegeOptions(parsed playbookArgs) (algebraic.Option[inventory.PrivilegePolicy], algebraic.Option[option.Username], error) {
	polOpt, err := clikit.BuildOptionalPrivilegePolicy(parsed.privMethodRaw, parsed.privNonInteract, parsed.privPromptPat)
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), algebraic.None[option.Username](), err
	}
	var userOpt algebraic.Option[option.Username]
	if strings.TrimSpace(parsed.privUserRaw) != "" {
		u, uErr := option.ParseUsername(parsed.privUserRaw)
		if uErr != nil {
			return algebraic.None[inventory.PrivilegePolicy](), algebraic.None[option.Username](), i18n.WrapS(
				clikit.ErrUsage, uErr, i18n.KeyCLIInvalidFlagValue,
				i18n.Str("flag", "--privilege-user"), i18n.BoundStr("value", parsed.privUserRaw),
			)
		}
		userOpt = algebraic.Some(u)
	}
	return polOpt, userOpt, nil
}
