package clikit_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type streamCapableRunner struct {
	traceID security.TraceID
	opID    security.OperationID
}

func (r *streamCapableRunner) Close(context.Context) error { return nil }
func (r *streamCapableRunner) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}
func (r *streamCapableRunner) NewOperationStream(_ context.Context, buf int) (*events.OperationStream, error) {
	return events.NewOperationStream(events.OperationStreamConfig{
		TraceID:         r.traceID,
		OperationID:     r.opID,
		OperationBuffer: buf,
	})
}

func TestRunWithOperationStream_TraceCaptureAndZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tid, _ := security.ParseTraceID("11112222333344445555666677778888")
	oid, _ := security.ParseOperationID("aaaa1111bbbb2222cccc3333dddd4444")
	runner := &streamCapableRunner{traceID: tid, opID: oid}

	tr, err := clikit.RunWithOperationStream(ctx, runner, false, func(_ context.Context, stream *events.OperationStream) error {
		if stream != nil {
			t.Fatal("disabled must pass nil stream")
		}
		return nil
	})
	if err != nil || tr.IsValid() {
		t.Fatalf("disabled expected empty trace, got tr=%+v err=%v", tr, err)
	}

	tr, err = clikit.RunWithOperationStream(ctx, runner, true, func(_ context.Context, stream *events.OperationStream) error {
		if stream == nil {
			t.Fatal("enabled must pass non-nil stream")
		}
		return nil
	})
	if err != nil || tr.IsValid() {
		t.Fatalf("unpublished stream expected empty trace, got tr=%+v err=%v", tr, err)
	}

	tr, err = clikit.RunWithOperationStream(ctx, runner, true, emitSampleStartedEvent)
	if err != nil || !tr.IsValid() || !tr.OperationID.Equal(oid) || !tr.TraceID.Equal(tid) {
		t.Fatalf("published stream expected exact trace, got tr=%+v err=%v", tr, err)
	}

	assertFailWithTraceEnvelope(t, tr, oid, tid)
}

func emitSampleStartedEvent(ctx context.Context, stream *events.OperationStream) error {
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:     stream.TraceID(),
		OperationID: algebraic.Some(stream.OperationID()),
		OccurredAt:  time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	ev, err := events.NewOperationStartedEvent(events.OperationStartedSpec{
		Meta:       meta,
		Capability: security.CapabilityExecute,
		Tool:       "exec",
		Action:     "run",
		Summary:    "test",
	})
	if err != nil {
		return err
	}
	return stream.Emit(ctx, ev)
}

func assertFailWithTraceEnvelope(t *testing.T, tr clikit.OperationTrace, oid security.OperationID, tid security.TraceID) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf}
	code := rt.FailWithTrace(clikit.ExitSSHError, true, tr, engine.ErrApprovalRequired)
	if code != clikit.ExitSSHError {
		t.Fatalf("FailWithTrace exit=%d, want %d", code, clikit.ExitSSHError)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outBuf.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal ErrorEnvelope: %v raw=%q", err, outBuf.String())
	}
	if env.OK || env.ErrorCode != "approval_required" || !env.OperationID.Equal(oid) || !env.TraceID.Equal(tid) {
		t.Fatalf("ErrorEnvelope trace mismatch: %+v", env)
	}
}
