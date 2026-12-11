package observability

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

type DockerContainerSummary = obsprobe.DockerContainerSummary

type ListDockerContainersRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	IncludeStopped  bool
	MaxContainers   int
	Profile         algebraic.Option[execution.LaunchProfile]
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

//xops:opaque
//xops:failclosed
type ListDockerContainersResult struct {
	containers    []DockerContainerSummary
	filteredCount int
	truncated     bool
	outcome       execution.ExecutionOutcome
	duration      algebraic.Duration
	valid         bool
}

func (r ListDockerContainersResult) IsValid() bool {
	return r.valid && r.outcome != nil && r.outcome.IsValid()
}
func (r ListDockerContainersResult) IsZero() bool { return !r.IsValid() }
func (r ListDockerContainersResult) Containers() []DockerContainerSummary {
	if r.IsValid() {
		return slices.Clone(r.containers)
	}
	return nil
}
func (r ListDockerContainersResult) FilteredCount() int {
	return algebraic.OrZero(r.IsValid(), r.filteredCount)
}
func (r ListDockerContainersResult) Truncated() bool { return r.IsValid() && r.truncated }
func (r ListDockerContainersResult) Outcome() execution.ExecutionOutcome {
	return algebraic.OrZero(r.IsValid(), r.outcome)
}
func (r ListDockerContainersResult) Duration() algebraic.Duration {
	return algebraic.OrZero(r.IsValid(), r.duration)
}

func (s *Service) ListDockerContainers(ctx context.Context, req ListDockerContainersRequest) (ListDockerContainersResult, error) {
	defer closeStream(req.OperationStream)
	base, maxItems, err := s.validateListDockerRequest(ctx, req)
	if err != nil {
		return ListDockerContainersResult{}, err
	}
	nodeID := resolveNodeID(base.hop, req.NodeID)
	cmd := obsprobe.FormatDockerPSCommand(req.IncludeStopped)
	gateReq, err := buildListDockerGateRequest(req, nodeID, maxItems, cmd)
	if err != nil {
		return ListDockerContainersResult{}, err
	}
	startedAt := s.clock.Now().UTC().Round(0)
	var captured []byte
	var streamTrunc bool
	out, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "list_docker_containers", gateReq, req.OperationStream,
		func(authCtx context.Context, _ security.OperationBinding, emitter *obsEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := applyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			stdoutTee := &boundedOutputTee{ctx: runCtx, emitter: emitter, kind: events.OutputStreamStdout, limit: obsprobe.DefaultDockerPSMaxBytes}
			stderrTee := &boundedOutputTee{ctx: runCtx, emitter: emitter, kind: events.OutputStreamStderr, limit: obsprobe.DefaultDockerPSMaxBytes}
			buildCmd := func(prof execution.LaunchProfile) (execution.CommandPlan, error) {
				return execution.NewCommandPlan(execution.CommandPlanSpec{
					Kind:           execution.PlanKindCommand,
					Profile:        prof,
					Command:        cmd,
					MaxOutputBytes: algebraic.Some(uint64(obsprobe.DefaultDockerPSMaxBytes)),
				})
			}
			execOut, execErr := s.execPOSIXInLease(runCtx, req.Plan, base.hop, base.prof, base.hasProf, nil, buildCmd, stdoutTee, stderrTee)
			captured, streamTrunc = stdoutTee.snapshot()
			return execOut, execErr
		})
	if gateErr != nil && (out == nil || !out.IsValid()) {
		return ListDockerContainersResult{}, gateErr
	}
	containers, filtered, parseTrunc := obsprobe.ParseDockerPSOutput(captured, maxItems)
	res := ListDockerContainersResult{
		containers:    containers,
		filteredCount: filtered,
		truncated:     streamTrunc || parseTrunc,
		outcome:       out,
		duration:      s.elapsed(startedAt),
		valid:         out != nil && out.IsValid(),
	}
	if gateErr != nil {
		return res, gateErr
	}
	if comp, ok := out.(*execution.OutcomeCompleted); ok && !comp.Succeeded() {
		return res, domi18n.E(domi18n.KeyUCObsDockerListFailed)
	}
	return res, nil
}

func (s *Service) validateListDockerRequest(ctx context.Context, req ListDockerContainersRequest) (posixCallBase, int, error) {
	base, err := s.validatePOSIXCall(ctx, req.Plan, req.Risk, req.Profile, req.Timeout)
	if err != nil {
		return posixCallBase{}, 0, err
	}
	maxItems := cmp.Or(req.MaxContainers, obsprobe.DefaultDockerPSMaxContainers)
	if maxItems < 1 || maxItems > obsprobe.MaxAllowedDockerPSContainers {
		return posixCallBase{}, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "max_containers"),
			domi18n.Int("value", maxItems),
			domi18n.Int("min", 1),
			domi18n.Int("max", obsprobe.MaxAllowedDockerPSContainers))
	}
	return base, maxItems, nil
}

func buildListDockerGateRequest(
	req ListDockerContainersRequest,
	nodeID string,
	maxItems int,
	cmd string,
) (gate.GateRequest[security.CapInspect], error) {
	return newObsGateReq[security.CapInspect](req.Plan, nodeID, security.OperationBindingSpec{
		Capability: security.CapabilityInspect,
		Tool:       toolObservability,
		Action:     "list_docker_containers",
		Parameters: map[string]string{
			"include_stopped": strconv.FormatBool(req.IncludeStopped),
			"max_containers":  strconv.Itoa(maxItems),
		},
	}, req.Risk.OrElse(security.RiskSafe), fmt.Sprintf("list docker containers on %s", nodeID), cmd,
		nil, cmdtexts.FromRawScript(cmd), nil, req.Approver, req.OperationStream)
}
