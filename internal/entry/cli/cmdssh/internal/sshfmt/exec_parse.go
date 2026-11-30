package sshfmt

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ExecArgs 保存 `xops exec` 参数解析产出的单机/批量执行参数、选项层与提权配置。
type ExecArgs struct {
	Common          clikit.CommonFlags
	Diag            clikit.DiagnosticFlags
	CLIOpts         option.OptionLayer
	RequestTTY      engine.RequestTTYMode
	TTYCount        int
	Targets         []string
	AllNodes        bool
	NodeIDs         []inventory.NodeID
	Tags            []inventory.Tag
	ExcludeNodes    []inventory.NodeID
	ExcludeTags     []inventory.Tag
	Concurrency     int
	FailFast        bool
	Stream          bool
	MaxOutputBytes  algebraic.Option[uint64]
	OutputDir       algebraic.Option[pathalg.LocalDir]
	Timeout         algebraic.Option[algebraic.Duration]
	Dialect         algebraic.Option[execution.LaunchDialect]
	Interpreter     execution.Interpreter
	LoginMode       execution.LoginMode
	WorkDir         algebraic.Option[pathalg.RemotePath]
	EnvVars         map[string]string
	PrivMethod      engine.PrivilegeMethod
	PrivMethodRaw   string
	PrivNonInteract bool
	PrivPromptPat   string
	PrivPolicy      algebraic.Option[inventory.PrivilegePolicy]
	PrivUser        string
	PrivPasswordRef algebraic.Option[secret.Ref]
	PromptPassword  bool
	CommandArgs     []string
}

// IsBatch 报告当前 exec 调用是否命中多节点批量路由。
func (a ExecArgs) IsBatch() bool {
	return a.AllNodes || len(a.NodeIDs) > 0 || len(a.Tags) > 0 || len(a.Targets) > 1
}

// HasActivePrivilegePolicy 报告是否显式配置了非 none 的持久化提权策略。
func (a ExecArgs) HasActivePrivilegePolicy() bool {
	p, ok := a.PrivPolicy.Get()
	return ok && p.Method() != inventory.PrivilegePolicyNone
}

// ParseExecArgs 解析 `xops exec` 全部短选项、长选项、目标选择器与远端命令参数。
func ParseExecArgs(args []string) (ExecArgs, error) {
	out := ExecArgs{
		CLIOpts: option.UnsetOptionLayer(),
		EnvVars: map[string]string{},
	}
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() {
		tok := cur.Peek()
		if tok == "--" {
			cur.Next()
			out.CommandArgs = cur.Rest()
			break
		}
		if tok == "-h" || tok == "--help" {
			out.Common.ShowHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			collectExecPositional(cur, &out)
			break
		}
		if err := parseExecFlag(cur, &out); err != nil {
			return ExecArgs{}, err
		}
		if out.Common.ShowHelp {
			return out, nil
		}
	}
	return finalizeExecArgs(out)
}

func collectExecPositional(cur *clikit.FlagCursor, out *ExecArgs) {
	rest := cur.Rest()
	if !out.IsBatch() && len(out.Targets) == 0 {
		out.Targets = []string{rest[0]}
		rest = rest[1:]
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
	}
	out.CommandArgs = rest
}

func parseExecFlag(cur *clikit.FlagCursor, out *ExecArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		return parseExecLongFlag(cur, out)
	}
	tok := cur.Next()
	return parseExecShortCluster(cur, tok[1:], out)
}

func parseExecShortCluster(cur *clikit.FlagCursor, cluster string, out *ExecArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		if out.Diag.ApplyShortFlag(ch) {
			continue
		}
		if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], &out.CLIOpts, &out.Common.ConfigFile); ok || err != nil {
			if err != nil || consumedRest {
				return err
			}
			continue
		}
		done, err := applyExecDedicatedShortFlag(cur, ch, cluster[i+1:], out)
		if err != nil || done {
			return err
		}
	}
	return nil
}

func applyExecDedicatedShortFlag(cur *clikit.FlagCursor, ch byte, rest string, out *ExecArgs) (done bool, err error) {
	switch ch {
	case 'h':
		out.Common.ShowHelp = true
		return true, nil
	case 'S':
		val, err := cur.ConsumeShortArg('S', rest)
		if err != nil {
			return true, err
		}
		return true, clikit.ApplyOptionKV(&out.CLIOpts, "ControlPath", val, "-S")
	case 't':
		out.TTYCount++
		if out.TTYCount >= 2 {
			out.RequestTTY = engine.RequestTTYForce
		} else {
			out.RequestTTY = engine.RequestTTYYes
		}
		return false, nil
	case 'T':
		out.TTYCount = 0
		out.RequestTTY = engine.RequestTTYNo
		return false, nil
	default:
		r, _ := utf8.DecodeRuneInString(string(ch))
		return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
	}
}

func parseExecLongFlag(cur *clikit.FlagCursor, out *ExecArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.Common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	if handled, err := parseExecSelectorFlag(cur, name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	if handled, err := parseExecRuntimeFlag(cur, name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	return parseExecPrivFlag(cur, name, inlineVal, hasEq, tok, out)
}

func parseExecSelectorFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, out *ExecArgs) (bool, error) {
	switch name {
	case "all":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.AllNodes = v
		return true, err
	case "target", "targets":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err == nil {
			out.Targets = append(out.Targets, clikit.SplitCSV(raw)...)
		}
		return true, err
	case "nodes":
		return true, appendParsedNodeIDs(cur, name, inlineVal, hasEq, &out.NodeIDs)
	case "exclude-nodes":
		return true, appendParsedNodeIDs(cur, name, inlineVal, hasEq, &out.ExcludeNodes)
	case "tags":
		return true, appendParsedTags(cur, name, inlineVal, hasEq, &out.Tags)
	case "exclude-tags":
		return true, appendParsedTags(cur, name, inlineVal, hasEq, &out.ExcludeTags)
	default:
		return false, nil
	}
}

func parseExecRuntimeFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, out *ExecArgs) (bool, error) {
	switch name {
	case "concurrency":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		out.Concurrency, err = clikit.ParsePositiveInt("--concurrency", raw)
		return true, err
	case "fail-fast":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.FailFast = v
		return true, err
	case "stream":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.Stream = v
		return true, err
	case "max-output-bytes":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		v, err := clikit.ParseNonNegUint64("--max-output-bytes", raw)
		if err == nil {
			out.MaxOutputBytes = algebraic.Some(v)
		}
		return true, err
	case "out-dir":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		d, err := pathalg.ParseLocalDir(raw)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--out-dir"), i18n.BoundStr("value", raw))
		}
		out.OutputDir = algebraic.Some(d)
		return true, nil
	case "timeout":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		d, err := clikit.ParsePositiveDuration("--timeout", raw)
		if err == nil {
			out.Timeout = algebraic.Some(d)
		}
		return true, err
	default:
		return parseExecPlanFlag(cur, name, inlineVal, hasEq, out)
	}
}
