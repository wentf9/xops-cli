// Package cmdtexts 提供命令与脚本文本提取的单一事实源纯函数。
package cmdtexts

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

func AppendRawCommandText(dst []string, seen map[string]struct{}, raw string) []string {
	if raw == "" {
		return dst
	}
	seen = ensureSeen(dst, seen)
	dst = appendUnique(dst, seen, raw)
	if !strings.ContainsAny(raw, "\r\n") {
		return dst
	}
	norm := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	for line := range strings.SplitSeq(norm, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			dst = appendUnique(dst, seen, trimmed)
		}
	}
	return dst
}

func AppendArgvTexts(dst []string, seen map[string]struct{}, argv []string) []string {
	if len(argv) == 0 {
		return dst
	}
	seen = ensureSeen(dst, seen)
	dst = AppendRawCommandText(dst, seen, strings.Join(argv, " "))
	for _, arg := range argv {
		dst = AppendRawCommandText(dst, seen, arg)
	}
	return dst
}

func FromCommandPlan(cmd execution.CommandPlan) []string {
	if !cmd.IsValid() {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	out = AppendRawCommandText(out, seen, cmd.Command())
	out = AppendArgvTexts(out, seen, cmd.Argv())
	return out
}

func FromCommandIntent(intent execution.CommandIntent) []string {
	if !intent.IsValid() {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	out = AppendRawCommandText(out, seen, intent.Command())
	out = AppendArgvTexts(out, seen, intent.Argv())
	return out
}

func FromRawScript(raw string) []string {
	return AppendRawCommandText(nil, nil, raw)
}

func FromPlaybook(
	pb playbook.Playbook,
	stepMatched func(playbook.Step) bool,
	lookupScript func(*playbook.StepScript) ([]byte, bool),
) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, st := range pb.StepSlice() {
		if stepMatched != nil && !stepMatched(st) {
			continue
		}
		var err error
		if out, err = appendStepActionTexts(st.Action(), lookupScript, seen, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendStepActionTexts(
	act playbook.StepAction,
	lookupScript func(*playbook.StepScript) ([]byte, bool),
	seen map[string]struct{},
	dst []string,
) ([]string, error) {
	switch v := act.(type) {
	case *playbook.StepShell:
		return AppendRawCommandText(dst, seen, v.Command()), nil
	case *playbook.StepScript:
		return appendStepScriptTexts(v, lookupScript, seen, dst), nil
	case *playbook.StepCopy, *playbook.StepTemplate:
		return dst, nil
	case *playbook.StepEnsure:
		var err error
		if dst, err = appendStepActionTexts(v.Check(), lookupScript, seen, dst); err != nil {
			return nil, err
		}
		return appendStepActionTexts(v.Action(), lookupScript, seen, dst)
	default:
		return nil, playbook.ErrInvalidStepAction
	}
}

func appendStepScriptTexts(
	script *playbook.StepScript,
	lookupScript func(*playbook.StepScript) ([]byte, bool),
	seen map[string]struct{},
	dst []string,
) []string {
	src := script.Source()
	dst = AppendRawCommandText(dst, seen, src.String())
	if base := src.Base(); base != "" {
		dst = AppendRawCommandText(dst, seen, base)
	}
	if lookupScript != nil {
		if body, ok := lookupScript(script); ok {
			dst = AppendRawCommandText(dst, seen, string(body))
		}
	}
	return AppendArgvTexts(dst, seen, script.Args())
}

func ensureSeen(dst []string, seen map[string]struct{}) map[string]struct{} {
	if seen != nil {
		return seen
	}
	seen = make(map[string]struct{}, len(dst)+4)
	for _, item := range dst {
		seen[item] = struct{}{}
	}
	return seen
}

func appendUnique(dst []string, seen map[string]struct{}, text string) []string {
	if _, dup := seen[text]; dup {
		return dst
	}
	seen[text] = struct{}{}
	return append(dst, text)
}
