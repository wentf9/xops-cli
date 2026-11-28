package autoplan

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

// AppendCommandLines 将原始命令或脚本文本及其拆分后的非空裁剪行确定性去重追加至 dst，
// 确保单行与多行脚本均能被 UTF-8 Glob 黑名单（如 "curl*"、"*.sh"）完整命中。
func AppendCommandLines(dst []string, seen map[string]struct{}, text string) []string {
	if text == "" {
		return dst
	}
	dst = appendUniqueText(dst, seen, text)
	if !strings.ContainsAny(text, "\r\n") {
		return dst
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	for line := range strings.SplitSeq(norm, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			dst = appendUniqueText(dst, seen, trimmed)
		}
	}
	return dst
}

func appendUniqueText(dst []string, seen map[string]struct{}, s string) []string {
	if _, dup := seen[s]; dup {
		return dst
	}
	seen[s] = struct{}{}
	return append(dst, s)
}

// ExtractCommandPlanTexts 提取 CommandPlan 的原始命令/脚本文本及 Argv 规范串联，
// 专供 gate.GateRequestSpec.CommandTexts 内存期黑名单评估（严禁落入 OperationBinding 或审计）。
func ExtractCommandPlanTexts(cmd execution.CommandPlan) []string {
	if !cmd.IsValid() {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	if raw := cmd.Command(); raw != "" {
		out = AppendCommandLines(out, seen, raw)
	}
	if argv := cmd.Argv(); len(argv) > 0 {
		out = appendUniqueText(out, seen, strings.Join(argv, " "))
	}
	return out
}

// CollectPlaybookCommandTexts 穷尽提取 Playbook 中命中至少一个目标节点的全部远端命令与脚本文本，
// 覆盖 StepShell、已冻结快照的 StepScript 正文与参数以及 StepEnsure 的 Check/Action 分支。
func CollectPlaybookCommandTexts(pb playbook.Playbook, targets []TargetMeta, scriptSources map[string][]byte) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, st := range pb.StepSlice() {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		var err error
		if out, err = collectActionCommandTexts(st.Action(), scriptSources, seen, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func collectActionCommandTexts(act playbook.StepAction, scriptSources map[string][]byte, seen map[string]struct{}, dst []string) ([]string, error) {
	switch v := act.(type) {
	case *playbook.StepShell:
		return AppendCommandLines(dst, seen, v.Command()), nil
	case *playbook.StepScript:
		if raw, ok := scriptSources[SourceCacheKey(v.Source(), v.SymlinkPolicy())]; ok {
			dst = AppendCommandLines(dst, seen, string(raw))
		}
		if args := v.Args(); len(args) > 0 {
			dst = appendUniqueText(dst, seen, strings.Join(args, " "))
		}
		return dst, nil
	case *playbook.StepCopy, *playbook.StepTemplate:
		return dst, nil
	case *playbook.StepEnsure:
		var err error
		if dst, err = collectActionCommandTexts(v.Check(), scriptSources, seen, dst); err != nil {
			return nil, err
		}
		return collectActionCommandTexts(v.Action(), scriptSources, seen, dst)
	default:
		return nil, ErrUnsupportedAction
	}
}

// ShouldRetryStep 判定普通 Playbook 步骤单次失败后是否允许继续退避重试：
//   - 铁律 1：OutcomeUnknown（含 StepStatusOutcomeUnknown）永不自动重试；
//   - 仅明确失败态（StepStatusFailed 且为非零退出的 OutcomeCompleted 或非授权阶段拒绝的 OutcomeNotStarted）
//     在未耗尽 retries 预算时允许重试；nil/无效结果一律失败关闭拒绝重试。
func ShouldRetryStep(status playbook.StepStatus, outcome execution.ExecutionOutcome, attempt, maxRetries int) bool {
	if attempt >= maxRetries || status != playbook.StepStatusFailed || outcome == nil || !outcome.IsValid() {
		return false
	}
	switch v := outcome.(type) {
	case *execution.OutcomeUnknown:
		return false
	case *execution.OutcomeNotStarted:
		return v.Phase() != execution.StartPhaseAuthorize
	case *execution.OutcomeCompleted:
		return !v.Succeeded()
	default:
		return false
	}
}
