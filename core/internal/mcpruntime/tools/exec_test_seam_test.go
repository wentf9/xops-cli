package tools

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

type stubExecRunner struct {
	execFn     func(context.Context, ucsess.ExecRequest) (execution.ExecutionOutcome, error)
	execPrivFn func(context.Context, ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
}

func (s *stubExecRunner) Exec(ctx context.Context, req ucsess.ExecRequest) (execution.ExecutionOutcome, error) {
	return s.execFn(ctx, req)
}

func (s *stubExecRunner) ExecWithSpill(ctx context.Context, req ucsess.ExecRequest, _ ucsess.RemoteSpillSpec) (ucsess.ExecSpillResult, error) {
	out, err := s.execFn(ctx, req)
	return ucsess.ExecSpillResult{Outcome: out}, err
}

func (s *stubExecRunner) ExecPrivileged(ctx context.Context, req ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	return s.execPrivFn(ctx, req)
}

func (s *stubExecRunner) ExecPrivilegedWithSpill(ctx context.Context, req ucsess.PrivilegeExecRequest, _ ucsess.RemoteSpillSpec) (ucsess.ExecSpillResult, error) {
	out, err := s.execPrivFn(ctx, req)
	return ucsess.ExecSpillResult{Outcome: out}, err
}

type stubBatchRunner struct {
	batchFn func(context.Context, ucauto.BatchExecRequest) (ucauto.BatchExecReport, error)
}

func (s *stubBatchRunner) BatchExec(ctx context.Context, req ucauto.BatchExecRequest) (ucauto.BatchExecReport, error) {
	return s.batchFn(ctx, req)
}

func SetExecBatchTestHooks(
	r *Registry,
	execFn func(context.Context, ucsess.ExecRequest) (execution.ExecutionOutcome, error),
	execPrivFn func(context.Context, ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error),
	batchFn func(context.Context, ucauto.BatchExecRequest) (ucauto.BatchExecReport, error),
) {
	if execFn != nil || execPrivFn != nil {
		r.execOps = &stubExecRunner{execFn: execFn, execPrivFn: execPrivFn}
	}
	if batchFn != nil {
		r.batchOps = &stubBatchRunner{batchFn: batchFn}
	}
}
