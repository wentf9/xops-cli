package autoplan

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
)

func ValidateBatchTarget(cmd execution.CommandPlan, intentOpt algebraic.Option[execution.CommandIntent]) (cmdbind.Target, error) {
	target, err := cmdbind.FromPlanOrIntent(cmd, intentOpt, ErrInvalidRequest)
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), err
	}
	if target.Kind() == execution.PlanKindScript && target.PTY() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY"))
	}
	return target, nil
}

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

func FormatPlaybookAuditCommand(pb playbook.Playbook, targets []TargetMeta, scriptSources map[string][]byte) string {
	steps := pb.StepSlice()
	parts := make([]string, 0, len(steps))
	for _, st := range steps {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		parts = append(parts, st.ID().String()+formatPlaybookStepAction(st.Action(), scriptSources))
	}
	return strings.Join(parts, "; ")
}

func formatPlaybookStepAction(act playbook.StepAction, scriptSources map[string][]byte) string {
	switch v := act.(type) {
	case *playbook.StepShell:
		var meta []string
		if wd, ok := v.WorkDir().Get(); ok && wd.IsValid() {
			meta = append(meta, "cwd="+wd.String())
		}
		if env := v.Env(); len(env) > 0 {
			meta = append(meta, "env=["+strings.Join(slices.Sorted(maps.Keys(env)), ",")+"]")
		}
		meta = append(meta, v.Command())
		return "[shell]: " + strings.Join(meta, " ")
	case *playbook.StepScript:
		var meta []string
		meta = append(meta, v.Source().String())
		if args := v.Args(); len(args) > 0 {
			meta = append(meta, strings.Join(args, " "))
		}
		if body, ok := scriptSources[SourceCacheKey(v.Source(), v.SymlinkPolicy())]; ok && len(body) > 0 {
			meta = append(meta, "|", strings.TrimSpace(string(body)))
		}
		return "[script]: " + strings.Join(meta, " ")
	case *playbook.StepCopy:
		return "[copy]: " + v.Source().String() + " -> " + v.Dest().String()
	case *playbook.StepTemplate:
		return "[template]: " + v.Source().String() + " -> " + v.Dest().String()
	case *playbook.StepEnsure:
		return "[ensure]: check(" + formatPlaybookStepAction(v.Check(), scriptSources) + ") => action(" + formatPlaybookStepAction(v.Action(), scriptSources) + ")"
	default:
		return "[unknown]"
	}
}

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
