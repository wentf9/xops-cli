package cmdops

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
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

type playbookInputState struct {
	hasFile  bool
	filePath string
	useStdin bool
}

// parsePlaybookArgs 委托 clispec.Playbook() 与 cliflag.Parse 解析 `playbook validate|run` 参数：
// 支持 8 项 OpenSSH 通用长别名与 6 项窄提权标志子集（R-M4），单趟按序回放 Occurrences 并以显式输入槽位状态
// 阻断空/空白文件与位置参数静默覆盖（R-M16）；命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon（R-N7）。
func parsePlaybookArgs(sub string, args []string) (playbookArgs, error) {
	leafSpec, ok := cliflag.FindSubcommand(clispec.Playbook(), sub)
	if !ok {
		return playbookArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "playbook"), i18n.BoundStr("sub", sub))
	}
	parsed, err := cliflag.Parse(leafSpec, args)
	if err != nil {
		return playbookArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(leafSpec, args, clikit.CommonFlags{})
		if hErr != nil {
			return playbookArgs{}, hErr
		}
		return playbookArgs{sub: leafSpec.Name, common: helpCommon}, nil
	}
	out := playbookArgs{
		sub:           leafSpec.Name,
		cliOpts:       option.UnsetOptionLayer(),
		symlinkPolicy: pathalg.SymlinkReject,
		extraVars:     map[string]string{},
	}
	var inputState playbookInputState
	for _, occ := range parsed.Occurrences {
		if err := applyPlaybookOccurrence(occ, &out, &inputState); err != nil {
			return playbookArgs{}, err
		}
	}
	filePath, err := resolvePlaybookInputPath(inputState, parsed.Positionals)
	if err != nil {
		return playbookArgs{}, err
	}
	out.filePath = filePath
	if err := out.cliOpts.Validate(); err != nil {
		return playbookArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func resolvePlaybookInputPath(in playbookInputState, pos []string) (string, error) {
	if len(pos) > 0 {
		if in.hasFile || in.useStdin {
			return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[0]))
		}
		if len(pos) > 1 {
			return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[1]))
		}
		trimmed := strings.TrimSpace(pos[0])
		if trimmed == "" {
			return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)), i18n.BoundStr("value", pos[0]))
		}
		return trimmed, nil
	}
	if in.hasFile {
		return in.filePath, nil
	}
	if in.useStdin {
		return "-", nil
	}
	return "", nil
}

func applyPlaybookOccurrence(occ cliflag.Occurrence, out *playbookArgs, in *playbookInputState) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.cliOpts); handled || err != nil {
		return err
	}
	if handled, err := applyPlaybookInputOccurrence(occ, in); handled || err != nil {
		return err
	}
	if handled, err := applyPlaybookCoreOccurrence(occ, out); handled || err != nil {
		return err
	}
	return applyPlaybookExecOrPrivOccurrence(occ, out)
}

func applyPlaybookInputOccurrence(occ cliflag.Occurrence, in *playbookInputState) (bool, error) {
	switch occ.ID {
	case "stdin":
		if occ.BoolVal {
			in.useStdin = true
			in.hasFile = false
			in.filePath = ""
		} else {
			in.useStdin = false
		}
		return true, nil
	case "file":
		trimmed := strings.TrimSpace(occ.Value)
		if trimmed == "" {
			return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--file"), i18n.BoundStr("value", occ.Value))
		}
		in.hasFile = true
		in.filePath = trimmed
		in.useStdin = false
		return true, nil
	default:
		return false, nil
	}
}

func applyPlaybookCoreOccurrence(occ cliflag.Occurrence, out *playbookArgs) (bool, error) {
	switch occ.ID {
	case "target":
		items, err := clikit.ParseNonEmptyCSV(clikit.OccFlagLabel(occ), occ.Value)
		if err != nil {
			return true, err
		}
		out.targets = append(out.targets, items...)
		return true, nil
	case "concurrency":
		v, err := clikit.ParsePositiveInt("--concurrency", occ.Value)
		out.concurrency = v
		return true, err
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", occ.Value)
		if err == nil {
			out.timeout = algebraic.Some(d)
		}
		return true, err
	case "var":
		k, v, err := clikit.ParseKeyValue("--var", occ.Value)
		if err == nil {
			out.extraVars[k] = v
		}
		return true, err
	case "scoped-root":
		d, err := pathalg.ParseLocalDir(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--scoped-root"), i18n.BoundStr("value", occ.Value))
		}
		out.scopedRoot = algebraic.Some(d)
		return true, nil
	case "symlink-policy":
		p, err := pathalg.ParseSymlinkPolicy(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", occ.Value))
		}
		out.symlinkPolicy = p
		return true, nil
	default:
		return false, nil
	}
}

func applyPlaybookExecOrPrivOccurrence(occ cliflag.Occurrence, out *playbookArgs) error {
	switch occ.ID {
	case "dialect":
		d, err := execution.ParseLaunchDialect(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", occ.Value))
		}
		out.dialect = algebraic.Some(d)
	case "interpreter":
		interp, err := execution.ParseInterpreter(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", occ.Value))
		}
		out.interpreter = interp
	case "login":
		lm, err := execution.ParseLoginMode(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", occ.Value))
		}
		out.loginMode = lm
	case "privilege":
		out.privMethodRaw = occ.Value
	case "privilege-non-interactive":
		out.privNonInteract = occ.BoolVal
	case "privilege-prompt-pattern":
		out.privPromptPat = occ.Value
	case "privilege-user":
		out.privUserRaw = occ.Value
	case "privilege-password-ref":
		ref, err := secret.ParseRef(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-password-ref"), i18n.BoundStr("value", occ.Value))
		}
		out.privPassRef = algebraic.Some(ref)
	case "prompt-privilege-password":
		out.promptPrivPass = occ.BoolVal
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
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
