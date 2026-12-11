package privpass_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestPartitionByPromptGroup_IsolatesUnknownBucket(t *testing.T) {
	type item struct {
		id int
		g  privpass.PromptGroup
	}
	in := []item{
		{1, privpass.PromptGroupTarget},
		{2, privpass.PromptGroupUser},
		{3, privpass.PromptGroupUnknown},
		{4, privpass.PromptGroupTarget},
		{5, privpass.PromptGroupUser},
		{6, privpass.PromptGroup(99)},
	}
	buckets := privpass.PartitionByPromptGroup(in, func(it item) privpass.PromptGroup { return it.g })
	if len(buckets[0]) != 2 || buckets[0][0].id != 2 || buckets[0][1].id != 5 {
		t.Fatalf("User bucket mismatch: %+v", buckets[0])
	}
	if len(buckets[1]) != 2 || buckets[1][0].id != 1 || buckets[1][1].id != 4 {
		t.Fatalf("Target bucket mismatch: %+v", buckets[1])
	}
	if len(buckets[2]) != 2 || buckets[2][0].id != 3 || buckets[2][1].id != 6 {
		t.Fatalf("Unknown bucket mismatch: %+v", buckets[2])
	}
	nonEmpty := privpass.NonEmptyPromptGroups(in[:2], func(it item) privpass.PromptGroup { return it.g })
	if len(nonEmpty) != 2 || nonEmpty[0][0].id != 2 || nonEmpty[1][0].id != 1 {
		t.Fatalf("NonEmptyPromptGroups mismatch: %+v", nonEmpty)
	}
}

func TestClassifyPrivilegeOutcomeAndShouldCancel(t *testing.T) {
	completed, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}
	if got := privpass.ClassifyPrivilegeOutcome(context.Background(), completed, ports.ErrClosed); got != completed {
		t.Fatalf("valid outcome must pass through unchanged")
	}
	pre := privpass.ClassifyPrivilegeOutcome(context.Background(), nil, ports.ErrAuthFailed)
	if pre.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("prestart sentinel must map to OutcomeNotStarted, got %v", pre.Kind())
	}
	unk := privpass.ClassifyPrivilegeOutcome(context.Background(), nil, ports.ErrClosed)
	if unk.Kind() != execution.OutcomeKindUnknown {
		t.Fatalf("transport error must map to OutcomeUnknown, got %v", unk.Kind())
	}
	unkNil := privpass.ClassifyPrivilegeOutcome(context.Background(), nil, nil)
	if unkNil.Kind() != execution.OutcomeKindUnknown {
		t.Fatalf("nil outcome + nil err must map to OutcomeUnknown, got %v", unkNil.Kind())
	}
	if !privpass.ShouldCancelAfterPromptErr(false, ports.ErrInteractionCanceled) ||
		!privpass.ShouldCancelAfterPromptErr(false, ports.ErrInteractionUnavailable) ||
		!privpass.ShouldCancelAfterPromptErr(true, errors.New("boom")) ||
		privpass.ShouldCancelAfterPromptErr(false, ports.ErrClosed) {
		t.Fatalf("ShouldCancelAfterPromptErr mismatch")
	}
}
