package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ExecArgs struct {
	Common           clikit.CommonFlags
	Diag             clikit.DiagnosticFlags
	CLIOpts          option.OptionLayer
	RequestTTY       engine.RequestTTYMode
	TTYCount         int
	Targets          []string
	AllNodes         bool
	Nodes            []string
	Tags             []inventory.Tag
	ExcludeNodes     []string
	ExcludeTags      []inventory.Tag
	Concurrency      int
	FailFast         bool
	Stream           bool
	MaxOutputBytes   algebraic.Option[uint64]
	OutputDir        algebraic.Option[pathalg.LocalDir]
	Timeout          algebraic.Option[algebraic.Duration]
	Encoding         engine.OutputEncoding
	Dialect          algebraic.Option[execution.LaunchDialect]
	Interpreter      execution.Interpreter
	LoginMode        execution.LoginMode
	WorkDir          algebraic.Option[pathalg.RemotePath]
	EnvVars          map[string]string
	ShellPath        string
	HasShell         bool
	ScriptArgs       []string
	SymlinkPolicy    pathalg.SymlinkPolicy
	HasSymlinkPolicy bool
	HasDash          bool
	Privilege        clikit.PrivilegeFlags
	Remember         clikit.RememberFlags
	CommandArgs      []string
}

type execParseState struct {
	out             ExecArgs
	rawPriv         clikit.RawPrivilegeFlags
	hasPosTarget    bool
	posTarget       string
	explicitTargets []string
	afterDash       []string
	passThrough     []string
}

func (a ExecArgs) HasInclusionSelector() bool {
	return a.AllNodes || len(a.Nodes) > 0 || len(a.Tags) > 0 || len(a.Targets) > 0
}

func (a ExecArgs) IsBatch() bool {
	return a.AllNodes || len(a.Nodes) > 0 || len(a.Tags) > 0 || len(a.Targets) > 1 || len(a.ExcludeNodes) > 0 || len(a.ExcludeTags) > 0
}

func (a ExecArgs) HasActivePrivilegePolicy() bool {
	return a.Privilege.IsActive()
}

func ParseExecArgs(args []string) (ExecArgs, error) {
	spec := clispec.Exec()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return ExecArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return ExecArgs{}, hErr
		}
		return ExecArgs{
			CLIOpts: option.UnsetOptionLayer(),
			Common:  helpCommon,
		}, nil
	}
	st := execParseState{
		out: ExecArgs{
			CLIOpts:  option.UnsetOptionLayer(),
			Encoding: engine.OutputEncodingAuto,
			EnvVars:  map[string]string{},
			HasDash:  parsed.DashPos.IsSome(),
		},
		afterDash:   parsed.AfterDash,
		passThrough: parsed.PassThrough,
	}
	if len(parsed.Positionals) > 0 {
		st.hasPosTarget = true
		st.posTarget = strings.TrimSpace(parsed.Positionals[0])
	}
	for _, occ := range parsed.Occurrences {
		if err := applyExecOccurrence(occ, &st); err != nil {
			return ExecArgs{}, err
		}
	}
	return finalizeExecArgs(st)
}

func applyExecOccurrence(occ cliflag.Occurrence, st *execParseState) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &st.out.Common); handled || err != nil {
		return err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &st.out.CLIOpts); handled || err != nil {
		return err
	}
	if clikit.ApplyDiagOccurrence(occ, &st.out.Diag) {
		return nil
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, &st.rawPriv, false); handled || err != nil {
		return err
	}
	if clikit.ApplyRememberOccurrence(occ, &st.out.Remember) {
		return nil
	}
	return applyExecDedicatedOccurrence(occ, st)
}

func applyExecDedicatedOccurrence(occ cliflag.Occurrence, st *execParseState) error {
	switch occ.ID {
	case "control-path":
		return clikit.ApplyOptionKV(&st.out.CLIOpts, "ControlPath", occ.Value, clikit.OccFlagLabel(occ))
	case "tty":
		applyExecTTYOccurrence(occ.BoolVal, &st.out)
		return nil
	case "no-tty":
		if occ.BoolVal {
			st.out.TTYCount = 0
			st.out.RequestTTY = engine.RequestTTYNo
		}
		return nil
	}
	if handled, err := applyExecSelectorOccurrence(occ, st); handled || err != nil {
		return err
	}
	if handled, err := applyExecRuntimeOccurrence(occ, st); handled || err != nil {
		return err
	}
	if handled, err := applyExecPlanOccurrence(occ, st); handled || err != nil {
		return err
	}
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", occ.RawFlag))
}

func applyExecTTYOccurrence(enabled bool, out *ExecArgs) {
	if !enabled {
		out.TTYCount = 0
		out.RequestTTY = engine.RequestTTYUnset
		return
	}
	out.TTYCount++
	if out.TTYCount >= 2 {
		out.RequestTTY = engine.RequestTTYForce
		return
	}
	out.RequestTTY = engine.RequestTTYYes
}

func applyExecSelectorOccurrence(occ cliflag.Occurrence, st *execParseState) (bool, error) {
	label := clikit.OccFlagLabel(occ)
	switch occ.ID {
	case "all":
		st.out.AllNodes = occ.BoolVal
		return true, nil
	case "target":
		return true, appendParsedTargetExprs(label, occ.Value, &st.explicitTargets)
	case "nodes":
		return true, appendParsedTargetExprs(label, occ.Value, &st.out.Nodes)
	case "exclude-nodes":
		return true, appendParsedTargetExprs(label, occ.Value, &st.out.ExcludeNodes)
	case "tags":
		return true, appendParsedTags(label, occ.Value, &st.out.Tags)
	case "exclude-tags":
		return true, appendParsedTags(label, occ.Value, &st.out.ExcludeTags)
	default:
		return false, nil
	}
}

func applyExecRuntimeOccurrence(occ cliflag.Occurrence, st *execParseState) (bool, error) {
	switch occ.ID {
	case "fail-fast":
		st.out.FailFast = occ.BoolVal
		return true, nil
	case "stream":
		st.out.Stream = occ.BoolVal
		return true, nil
	case "concurrency", "max-output-bytes", "out-dir", "timeout", "encoding", "shell":
		return true, applyExecRuntimeValue(occ.ID, occ.Value, &st.out)
	default:
		return false, nil
	}
}

func applyExecRuntimeValue(id, raw string, out *ExecArgs) error {
	switch id {
	case "concurrency":
		v, err := clikit.ParsePositiveInt("--concurrency", raw)
		out.Concurrency = v
		return err
	case "max-output-bytes":
		v, err := clikit.ParseNonNegUint64("--max-output-bytes", raw)
		if err == nil {
			out.MaxOutputBytes = algebraic.Some(v)
		}
		return err
	case "out-dir":
		d, err := pathalg.ParseLocalDir(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--out-dir"), i18n.BoundStr("value", raw))
		}
		out.OutputDir = algebraic.Some(d)
		return nil
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", raw)
		if err == nil {
			out.Timeout = algebraic.Some(d)
		}
		return err
	case "encoding":
		enc, err := engine.ParseOutputEncoding(raw)
		if err != nil {
			return i18n.WrapS(
				clikit.ErrUsage,
				err,
				i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--encoding"),
				i18n.Str("allowed", "auto|utf8|raw"),
				i18n.BoundStr("value", raw),
			)
		}
		out.Encoding = enc
		return nil
	case "shell":
		out.ShellPath = raw
		out.HasShell = true
		return nil
	default:
		return nil
	}
}
