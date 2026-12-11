package privpass

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	if runErr == nil {
		return opstream.ClassifyPostStartOutcome(ctx, nil, domi18n.E(domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "outcome")))
	}
	preErrs := [...]error{
		ports.ErrAuthFailed,
		ports.ErrPermissionDenied,
		ports.ErrNotFound,
		ports.ErrVaultLocked,
		ports.ErrSecretNotFound,
		ports.ErrInteractionUnavailable,
		ports.ErrInteractionCanceled,
		ports.ErrInvalidArgument,
		ports.ErrUnsupported,
	}
	if slices.ContainsFunc(preErrs[:], func(t error) bool { return errors.Is(runErr, t) }) {
		return opstream.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", runErr)
	}
	return opstream.ClassifyPostStartOutcome(ctx, nil, runErr)
}

func ShouldCancelAfterPromptErr(failFast bool, err error) bool {
	return failFast || errors.Is(err, ports.ErrInteractionCanceled) || errors.Is(err, ports.ErrInteractionUnavailable)
}

func PartitionByPromptGroup[T any](items []T, groupOf func(T) PromptGroup) [3][]T {
	var groups [3][]T
	for _, item := range items {
		switch groupOf(item) {
		case PromptGroupUser:
			groups[0] = append(groups[0], item)
		case PromptGroupTarget:
			groups[1] = append(groups[1], item)
		default:
			groups[2] = append(groups[2], item)
		}
	}
	return groups
}

func NonEmptyPromptGroups[T any](items []T, groupOf func(T) PromptGroup) [][]T {
	buckets := PartitionByPromptGroup(items, groupOf)
	out := make([][]T, 0, len(buckets))
	for _, b := range buckets {
		if len(b) > 0 {
			out = append(out, b)
		}
	}
	return out
}
