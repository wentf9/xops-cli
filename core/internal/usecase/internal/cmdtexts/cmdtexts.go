// Package cmdtexts 提供全仓单一事实源的命令与脚本文本提取纯函数，
// 专供 session、automation 与 observability 在安全门控评估期填充 GateRequestSpec.CommandTexts。
//
// 安全与架构约束：
//   - 本包仅依赖标准库 "strings"、core/domain/execution 与 core/domain/playbook，零反向依赖与零副作用；
//   - 返回的文本切片仅供 gate 内存期 UTF-8 Glob 黑名单匹配，严禁写入 OperationBinding、审计、事件流或摘要；
//   - 多行命令/脚本与 Argv 多参/单参内嵌换行均会规范拆行去重保序，防止跨行或参数拼接绕过单行黑名单。
package cmdtexts

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

// AppendRawCommandText 将原始命令或脚本文本去重保序追加至 dst；
// 若包含 CR/LF，则先将 "\r\n" 与 "\r" 归一为 "\n" 拆行，并将非空 TrimSpace 行确定性去重追加。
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

// AppendArgvTexts 对非空参数向量同时提取空格拼接串与每个独立参数（均经 AppendRawCommandText 展开内嵌多行），
// 捕获跨参数模式（如 "rm -rf /"、"sh deploy.sh --force"）与单参内嵌脚本（如 sh -c "ok\nrm -rf /"）。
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

// FromCommandPlan 提取 CommandPlan 的原始命令/脚本文本与参数向量（含多行与单参展开）；无效零值返回 nil。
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

// FromRawScript 提取原始命令或脚本文本（含多行规范拆分与去重保序）；空串返回 nil。
func FromRawScript(raw string) []string {
	return AppendRawCommandText(nil, nil, raw)
}

// FromPlaybook 穷尽提取 Playbook 中命中过滤条件步骤的全部远端命令与脚本文本：
//   - stepMatched 为 nil 时视为全部步骤命中；
//   - *playbook.StepScript 同时提取 Source 规范路径、Source 基名、lookupScript 返回的脚本正文及 Args；
//   - *playbook.StepEnsure 递归提取 Check 与 Action 两条子分支；
//   - 未知或 nil StepAction 严格失败关闭返回 playbook.ErrInvalidStepAction。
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
