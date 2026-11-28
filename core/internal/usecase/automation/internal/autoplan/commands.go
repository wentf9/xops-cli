package autoplan

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
)

// CollectPlaybookCommandTexts 复用单源 cmdtexts.FromPlaybook 穷尽提取 Playbook 中命中至少一个目标节点的全部远端命令与脚本文本，
// 覆盖 StepShell、StepScript（Source 路径/基名、已冻结正文与全量 Args）及 StepEnsure 的 Check/Action 分支。
func CollectPlaybookCommandTexts(pb playbook.Playbook, targets []TargetMeta, scriptSources map[string][]byte) ([]string, error) {
	texts, err := cmdtexts.FromPlaybook(
		pb,
		func(st playbook.Step) bool { return StepMatchesAnyTarget(st, targets) },
		func(sc *playbook.StepScript) ([]byte, bool) {
			raw, ok := scriptSources[SourceCacheKey(sc.Source(), sc.SymlinkPolicy())]
			return raw, ok
		},
	)
	if err != nil {
		if errors.Is(err, playbook.ErrInvalidStepAction) {
			return nil, domi18n.WrapSentinel(ErrUnsupportedAction, err)
		}
		return nil, err
	}
	return texts, nil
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
