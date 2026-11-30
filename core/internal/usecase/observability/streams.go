package observability

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

// StreamLogs 在严格 POSIX Bourne 校验（INV-E4）与 CapInspect 能力门控下流式采集远端文件或 Docker 容器日志：
//   - 文件日志在非 DirectOperator 配置档下执行 Round-2 软链规范化防受保护文件（如 /etc/shadow）读取逃逸；
//   - Docker 容器名按白名单正则强校验并用 QuotePOSIX 转义，彻底阻断参数与 Shell 注入；
//   - 输出受 MaxOutputBytes 与本地有界上限双重保护，Follow=true 触达 maxBytes 时确定性停止且流向 OperationStream。
type logReqPrepared struct {
	posixCallBase
	tailN    int
	maxBytes uint64
	cmd      string
}

func (s *Service) StreamLogs(ctx context.Context, req LogStreamRequest) (LogStreamResult, error) {
	defer closeStream(req.OperationStream)
	prep, err := s.validateLogRequest(ctx, req)
	if err != nil {
		return LogStreamResult{}, err
	}
	nodeID := resolveNodeID(prep.hop, req.NodeID)
	gateReq, err := s.buildLogGateRequest(req, prep.hop, nodeID, prep.tailN, prep.cmd)
	if err != nil {
		return LogStreamResult{}, err
	}
	startedAt := s.clock.Now().UTC().Round(0)
	var captured []byte
	var truncated bool
	out, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "stream_logs", gateReq, req.OperationStream,
		func(authCtx context.Context, binding security.OperationBinding, emitter *obsEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := applyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			streamCtx, cancelLimit := context.WithCancelCause(runCtx)
			defer cancelLimit(nil)
			tee := &boundedOutputTee{ctx: streamCtx, emitter: emitter, kind: events.OutputStreamStdout, mirror: req.Output, limit: prep.maxBytes}
			if req.Follow {
				tee.onLimit = func() { cancelLimit(errLogLimitReached) }
			}
			errTee := &boundedOutputTee{ctx: streamCtx, emitter: emitter, kind: events.OutputStreamStderr, limit: prep.maxBytes}
			var preCheck func(context.Context, *pool.Lease) error
			if req.Target.Kind() == LogTargetFile && s.enforceStrictPaths() {
				preCheck = func(lCtx context.Context, lease *pool.Lease) error {
					return withLeaseRemoteFS(lCtx, lease, func(rfs ports.RemoteFSPort) error {
						return verifyRemotePathAuthorized(lCtx, true, rfs, binding, req.Target.FilePath())
					})
				}
			}
			buildCmd := func(prof execution.LaunchProfile) (execution.CommandPlan, error) {
				return execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: prof, Command: prep.cmd, MaxOutputBytes: algebraic.Some(prep.maxBytes)})
			}
			execOut, execErr := s.execPOSIXInLease(streamCtx, req.Plan, prep.hop, prep.prof, prep.hasProf, preCheck, buildCmd, tee, errTee)
			captured, truncated = tee.snapshot()
			if req.Follow && errors.Is(context.Cause(streamCtx), errLogLimitReached) {
				// 只读跟随日志主动达到 maxBytes 上限：收敛为确定性有界完成，避免触发 OutcomeUnknown 误报。
				truncated = true
				doneOut, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), true)
				return doneOut, nil
			}
			return execOut, execErr
		})
	if gateErr != nil && (out == nil || !out.IsValid()) {
		return LogStreamResult{}, gateErr
	}
	return LogStreamResult{outcome: out, data: captured, truncated: truncated, duration: s.elapsed(startedAt), valid: out != nil && out.IsValid()}, gateErr
}

func (s *Service) validateLogRequest(ctx context.Context, req LogStreamRequest) (logReqPrepared, error) {
	base, err := s.validatePOSIXCall(ctx, req.Plan, req.Risk, req.Profile, req.Timeout)
	if err != nil {
		return logReqPrepared{}, err
	}
	if !req.Target.IsValid() {
		return logReqPrepared{}, ErrInvalidLogTarget
	}
	tailN, maxBytes := pickIf(req.TailLines == 0, defaultLogTailLines, req.TailLines), pickIf(req.MaxBytes == 0, uint64(defaultLogMaxBytes), req.MaxBytes)
	if tailN < 1 || tailN > maxLogTailLines || maxBytes > maxAllowedLogBytes {
		return logReqPrepared{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tail_lines/max_bytes"))
	}
	cmd, err := obsprobe.FormatLogCommand(req.Target, tailN, req.Follow)
	if err != nil {
		return logReqPrepared{}, err
	}
	return logReqPrepared{posixCallBase: base, tailN: tailN, maxBytes: maxBytes, cmd: cmd}, nil
}

func (s *Service) buildLogGateRequest(req LogStreamRequest, hop plan.HopSpec, nodeID string, tailN int, cmd string) (gate.GateRequest[security.CapInspect], error) {
	var paths []string
	targetDesc := req.Target.Container()
	if req.Target.Kind() == LogTargetFile {
		targetDesc = req.Target.FilePath().String()
		paths = []string{targetDesc}
	}
	bindSpec := security.OperationBindingSpec{
		Capability: security.CapabilityInspect, Tool: toolObservability, Action: "stream_logs",
		NodeID: nodeID, Endpoint: algebraic.Some(hop.Endpoint()), CanonicalPaths: paths,
		PlanDigest: algebraic.Some(req.Plan.PlanDigest().SecurityDigest()),
		Parameters: map[string]string{"target_kind": req.Target.Kind().String(), "target": targetDesc, "tail_lines": strconv.Itoa(tailN), "follow": strconv.FormatBool(req.Follow)},
	}
	var canonFn gate.CanonicalizeFunc
	if s.enforceStrictPaths() && req.Target.Kind() == LogTargetFile {
		canonFn = s.makeLogFileCanonicalizer(req.Plan, bindSpec, req.Target.FilePath())
	}
	return newObsGateReq[security.CapInspect](bindSpec, req.Risk.OrElse(security.RiskSafe), fmt.Sprintf("stream %s logs %s on %s", req.Target.Kind(), targetDesc, nodeID), paths, cmdtexts.FromRawScript(cmd), canonFn, req.Approval, req.OperationStream)
}

func (s *Service) makeLogFileCanonicalizer(connPlan plan.SealedConnectionPlan, baseSpec security.OperationBindingSpec, target pathalg.RemotePath) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		var canon pathalg.RemotePath
		err := s.pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return withLeaseRemoteFS(leaseCtx, lease, func(rfs ports.RemoteFSPort) error {
				var rErr error
				canon, rErr = resolveCanonicalRemotePath(leaseCtx, rfs, target)
				return rErr
			})
		})
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		// 严格单调并集：同时保留词法路径与规范化真实路径，满足 Round-2 仅增不减策略约束（ADR-008）。
		paths := []string{target.String()}
		if cs := canon.String(); cs != target.String() {
			paths = append(paths, cs)
			slices.Sort(paths)
		}
		baseSpec.CanonicalPaths = paths
		canBind, err := security.NewOperationBinding(baseSpec)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		return gate.CanonicalizeResult{Binding: canBind, Paths: paths}, nil
	}
}

type metricsReqPrepared struct {
	posixCallBase
	interval         algebraic.Duration
	maxSamples, topN int
	sortBy           ProcessSortBy
	script           string
}

// StreamMetrics 在严格 POSIX Bourne 校验与 CapInspect 门控下流式采集远端 /proc NDJSON 主机指标，
// 逐行实时解析并盖采样时钟、计算 CPU 增量利用率、确定性排序 Top-N 进程并推送至 OperationStream 与 OnFrame。
func (s *Service) StreamMetrics(ctx context.Context, req MetricsStreamRequest) (MetricsStreamResult, error) {
	defer closeStream(req.OperationStream)
	prep, err := s.validateMetricsRequest(ctx, req)
	if err != nil {
		return MetricsStreamResult{}, err
	}
	nodeID := resolveNodeID(prep.hop, req.NodeID)
	gateReq, err := buildMetricsGateRequest(req, prep.hop, nodeID, prep)
	if err != nil {
		return MetricsStreamResult{}, err
	}
	startedAt := s.clock.Now().UTC().Round(0)
	var frames []HostMetricsFrame
	out, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "stream_metrics", gateReq, req.OperationStream,
		func(authCtx context.Context, _ security.OperationBinding, emitter *obsEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := applyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			// 每帧依序发射 OperationStream 指标事件并回调用户 OnFrame（与解析锁解耦，锁外同步执行）。
			streamW := obsprobe.NewMetricsStreamWriter(nodeID, s.clock, prep.maxSamples, prep.topN, prep.sortBy, func(frame HostMetricsFrame) {
				emitMetricsFrameEvents(runCtx, emitter, frame, prep.interval)
				if req.OnFrame != nil {
					req.OnFrame(frame)
				}
			})
			buildCmd := func(prof execution.LaunchProfile) (execution.CommandPlan, error) {
				maxOut := min(max(uint64(prep.maxSamples)*65536, uint64(defaultLogMaxBytes)), execution.MaxAllowedOutputBytes)
				return execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: prof, Command: prep.script, MaxOutputBytes: algebraic.Some(maxOut)})
			}
			execOut, execErr := s.execPOSIXInLease(runCtx, req.Plan, prep.hop, prep.prof, prep.hasProf, nil, buildCmd, streamW, nil)
			streamW.Flush()
			frames = streamW.Snapshot()
			return execOut, execErr
		})
	if gateErr != nil && (out == nil || !out.IsValid()) {
		return MetricsStreamResult{}, gateErr
	}
	return MetricsStreamResult{frames: frames, outcome: out, duration: s.elapsed(startedAt), valid: out != nil && out.IsValid()}, gateErr
}

func (s *Service) validateMetricsRequest(ctx context.Context, req MetricsStreamRequest) (metricsReqPrepared, error) {
	base, err := s.validatePOSIXCall(ctx, req.Plan, req.Risk, req.Profile, req.Timeout)
	if err != nil {
		return metricsReqPrepared{}, err
	}
	interval := req.Interval.OrElse(algebraic.FromStdDuration(defaultMetricsInterval))
	maxSamples, topN, sortBy := pickIf(req.MaxSamples == 0, 1, req.MaxSamples), pickIf(req.TopProcesses == 0, defaultMetricsTopProcs, req.TopProcesses), req.SortBy.OrElse(ProcessSortCPU)
	if interval.Std() < minMetricsInterval || interval.Std() > maxMetricsInterval ||
		maxSamples < 1 || maxSamples > maxMetricsSamples || topN < 0 || topN > maxMetricsTopProcs || !sortBy.IsValid() {
		return metricsReqPrepared{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "metrics_params"))
	}
	p := metricsReqPrepared{posixCallBase: base, interval: interval, maxSamples: maxSamples, topN: topN, sortBy: sortBy}
	p.script = obsprobe.FormatMetricsProbeScript(interval, maxSamples, topN, sortBy)
	return p, nil
}

func buildMetricsGateRequest(req MetricsStreamRequest, hop plan.HopSpec, nodeID string, p metricsReqPrepared) (gate.GateRequest[security.CapInspect], error) {
	return newObsGateReq[security.CapInspect](security.OperationBindingSpec{
		Capability: security.CapabilityInspect, Tool: toolObservability, Action: "stream_metrics",
		NodeID: nodeID, Endpoint: algebraic.Some(hop.Endpoint()), PlanDigest: algebraic.Some(req.Plan.PlanDigest().SecurityDigest()),
		Parameters: map[string]string{"interval": p.interval.String(), "max_samples": strconv.Itoa(p.maxSamples), "top_processes": strconv.Itoa(p.topN), "sort_by": p.sortBy.String()},
	}, req.Risk.OrElse(security.RiskSafe), fmt.Sprintf("stream metrics (%d samples) on %s", p.maxSamples, nodeID), nil, cmdtexts.FromRawScript(p.script), nil, req.Approval, req.OperationStream)
}

func emitMetricsFrameEvents(ctx context.Context, emitter *obsEmitter, f HostMetricsFrame, interval algebraic.Duration) {
	if emitter == nil {
		return
	}
	labels := map[string]string{"node": f.NodeID}
	emitter.emitMetric(ctx, "host.cpu.percent", "percent", f.CPUPercent, interval, labels)
	emitter.emitMetric(ctx, "host.mem.percent", "percent", f.MemPercent, interval, labels)
	emitter.emitMetric(ctx, "host.load.1m", "load", f.Load1, interval, labels)
}
