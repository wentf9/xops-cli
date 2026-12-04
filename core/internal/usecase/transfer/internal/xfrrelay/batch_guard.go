package xfrrelay

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

// BatchNodeStreamGuard 统一托管批量 SCP 单目标节点的 OperationStream 全周期：
// 构造时发射 OperationStartedEvent，Finish 通过 atomic.Bool.CompareAndSwap 幂等发射唯一一次
// OperationCompletedEvent 并闭合节点流，FinishOnPanic 供并发与延迟重试阶段统一 defer 兜底。
type BatchNodeStreamGuard struct {
	clock     ports.Clock
	startedAt time.Time
	emitter   *xfrcore.Emitter
	stream    *events.OperationStream
	finished  atomic.Bool
}

// NewBatchNodeStreamGuard 创建批量 SCP 单节点事件流守卫并立即发射 OperationStartedEvent。
func NewBatchNodeStreamGuard(
	ctx context.Context,
	clock ports.Clock,
	nodeStream *events.OperationStream,
	t PreparedBatchTarget,
	remoteDest pathalg.RemotePath,
	traceID security.TraceID,
	opID security.OperationID,
) *BatchNodeStreamGuard {
	startedAt := clock.Now().UTC().Round(0)
	emitter := xfrcore.NewEmitter(nodeStream, clock, traceID, opID, security.CapabilityTransfer, t.NodeID.String())
	emitter.EmitBuilt(ctx, func(m events.EventMeta) (events.Event, error) {
		return events.NewOperationStartedEvent(events.OperationStartedSpec{
			Meta:       m,
			Capability: security.CapabilityTransfer,
			Tool:       "scp",
			Action:     "upload",
			PlanDigest: algebraic.Some(t.Plan.PlanDigest()),
			Summary:    "scp upload -> " + remoteDest.String(),
		})
	})
	return &BatchNodeStreamGuard{
		clock:     clock,
		startedAt: startedAt,
		emitter:   emitter,
		stream:    nodeStream,
	}
}

// Emitter 返回该节点绑定的结构化事件发射器（未配置节点流时为 nil）。
func (g *BatchNodeStreamGuard) Emitter() *xfrcore.Emitter {
	if g == nil {
		return nil
	}
	return g.emitter
}

// StartedAt 返回节点任务开始时刻。
func (g *BatchNodeStreamGuard) StartedAt() time.Time {
	if g == nil {
		return time.Time{}
	}
	return g.startedAt
}

// IsFinished 报告该节点事件流是否已完成终态发射并闭合。
func (g *BatchNodeStreamGuard) IsFinished() bool {
	return g == nil || g.finished.Load()
}

// Finish 幂等发射单节点 OperationCompletedEvent 并闭合流，返回节点执行耗时。
func (g *BatchNodeStreamGuard) Finish(ctx context.Context, runErr error) algebraic.Duration {
	if g == nil {
		return algebraic.ZeroDuration()
	}
	if g.finished.CompareAndSwap(false, true) {
		g.emitter.EmitCompleted(ctx, g.startedAt, runErr)
		if g.stream != nil {
			g.stream.Close()
		}
	}
	if g.clock == nil {
		return algebraic.ZeroDuration()
	}
	return algebraic.FromStdDuration(max(g.clock.Since(g.startedAt), 0))
}

// FinishOnPanic 在尚未调用 Finish 时幂等发射 gate.ErrOperationPanicked 终态事件并闭合节点流；
// 已正常 Finish 的节点调用本方法为空操作。
func (g *BatchNodeStreamGuard) FinishOnPanic(ctx context.Context) {
	if g == nil || !g.finished.CompareAndSwap(false, true) {
		return
	}
	g.emitter.EmitCompleted(ctx, g.startedAt, gate.ErrOperationPanicked)
	if g.stream != nil {
		g.stream.Close()
	}
}

// DeferredBatchTarget 描述批量 SCP 中延迟或强制合并到主协程按认证域聚合提示执行的单目标状态
// （按需延迟目标携带已启动的 Guard；强制提示目标初始 Guard 为 nil，待进入租约前由 EnsureGuard 惰性创建）。
type DeferredBatchTarget struct {
	Idx         int
	Guard       *BatchNodeStreamGuard
	MethodLabel string
	Group       privpass.PromptGroup
}

// NeedsBatchInteractivePrompt 报告目标提权配置是否要求显式交互提示提权口令。
func NeedsBatchInteractivePrompt(p xfrcore.ResolvedTransferPrivilege) bool {
	return p.Active && p.PromptMode == ports.PrivilegePromptForce && p.PasswordRef.IsNone() && !p.NonInteractive
}

// ForcedBatchGroup 描述批量 SCP 强制交互提示（PrivilegePromptForce）下按认证域聚合的一组目标索引。
type ForcedBatchGroup struct {
	Group       privpass.PromptGroup
	MethodLabel string
	Indices     []int
}

// PartitionForcedBatchTargets 将批量目标划分为“非强制交互索引”与“按 privpass.PromptGroup 确定性分组的强制交互组”：
// 仅 NeedsBatchInteractivePrompt(t.Priv) 为真的目标进入强制交互组（PromptGroupUser 先于 PromptGroupTarget，组内保序），
// 非强制目标独立于 PromptSecret 闭包之外执行，防止 SecretBox 跨认证域混用或在非提权/免密目标上滞留。
func PartitionForcedBatchTargets(targets []PreparedBatchTarget) ([]int, []ForcedBatchGroup) {
	var nonForced, userIdx, targetIdx, otherIdx []int
	for i, t := range targets {
		if !NeedsBatchInteractivePrompt(t.Priv) {
			nonForced = append(nonForced, i)
			continue
		}
		switch privpass.PromptGroupForMethod(t.Priv.StreamReq.Method()) {
		case privpass.PromptGroupUser:
			userIdx = append(userIdx, i)
		case privpass.PromptGroupTarget:
			targetIdx = append(targetIdx, i)
		default:
			otherIdx = append(otherIdx, i)
		}
	}
	buckets := [...]struct {
		group   privpass.PromptGroup
		indices []int
	}{
		{privpass.PromptGroupUser, userIdx},
		{privpass.PromptGroupTarget, targetIdx},
		{privpass.PromptGroupUnknown, otherIdx},
	}
	groups := make([]ForcedBatchGroup, 0, len(buckets))
	for _, b := range buckets {
		if len(b.indices) > 0 {
			groups = append(groups, ForcedBatchGroup{
				Group:       b.group,
				MethodLabel: targets[b.indices[0]].Priv.MethodLabel,
				Indices:     b.indices,
			})
		}
	}
	return nonForced, groups
}

// ShouldCancelAfterPromptErr 判定提权交互提示失败后是否应立即取消批量运行上下文：
// 除显式 FailFast 外，用户主动取消（ErrInteractionCanceled）或交互端口不可用（ErrInteractionUnavailable）
// 均须立即取消 runCtx，防止后续认证域分组重复弹出无效提示。
func ShouldCancelAfterPromptErr(failFast bool, err error) bool {
	return failFast || errors.Is(err, ports.ErrInteractionCanceled) || errors.Is(err, ports.ErrInteractionUnavailable)
}

// AppendForcedBatchTargets 将强制交互分组中的目标展开追加到延迟目标切片（Guard 置 nil 供执行期惰性创建），
// 便于 Round-2 规范化与顺序批量执行共享统一的按 PromptGroup 合并逻辑。
func AppendForcedBatchTargets(dst []DeferredBatchTarget, forcedGroups []ForcedBatchGroup) []DeferredBatchTarget {
	for _, grp := range forcedGroups {
		for _, idx := range grp.Indices {
			dst = append(dst, DeferredBatchTarget{
				Idx:         idx,
				MethodLabel: grp.MethodLabel,
				Group:       grp.Group,
			})
		}
	}
	return dst
}

// DeferredBatchHooks 聚合批量 SCP 延迟与强制提示分组执行阶段的单目标生命周期回调：
//   - EnsureGuard（可选）：在强制提示目标首次进入租约执行前惰性创建 BatchNodeStreamGuard 并发射 Started；
//   - OnExec：在已建立提权 RemoteFSPort 租约内执行单目标上传；
//   - OnFinish：幂等记录目标终态结果并收口节点事件流。
type DeferredBatchHooks struct {
	EnsureGuard func(ctx context.Context, d DeferredBatchTarget, t PreparedBatchTarget) *BatchNodeStreamGuard
	OnExec      func(rfsCtx context.Context, d DeferredBatchTarget, t PreparedBatchTarget, rfs ports.RemoteFSPort) error
	OnFinish    func(d DeferredBatchTarget, runErr error)
}

// FinishDeferredOnPanic 对切片中所有尚未终结的延迟目标幂等发射 panic 终态事件并闭合流。
func FinishDeferredOnPanic(ctx context.Context, deferred []DeferredBatchTarget) {
	for _, d := range deferred {
		d.Guard.FinishOnPanic(ctx)
	}
}

// GroupDeferredBatchTargets 按确定性认证域顺序（PromptGroupUser 先于 PromptGroupTarget）分组延迟目标，
// 并保持每组内原始节点索引序不变。
func GroupDeferredBatchTargets(deferred []DeferredBatchTarget) [][]DeferredBatchTarget {
	var userGroup, targetGroup, otherGroup []DeferredBatchTarget
	for _, d := range deferred {
		switch d.Group {
		case privpass.PromptGroupUser:
			userGroup = append(userGroup, d)
		case privpass.PromptGroupTarget:
			targetGroup = append(targetGroup, d)
		default:
			otherGroup = append(otherGroup, d)
		}
	}
	groups := make([][]DeferredBatchTarget, 0, 3)
	for _, g := range [][]DeferredBatchTarget{userGroup, targetGroup, otherGroup} {
		if len(g) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}

// RunDeferredBatchRetry 在主协程按 privpass.PromptGroup 确定性分组提示（统一合并同认证域的按需延迟目标
// 与 PrivilegePromptForce 强制提示目标），并在单次 PromptSecret 同步闭包内顺序复用热连接完成执行；
// 严守 SecretBox 单协程不变量、runCtx 一致取消语义与 panic 终态兜底。
//
//xops:syncclosure
func RunDeferredBatchRetry(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	targets []PreparedBatchTarget,
	deferred []DeferredBatchTarget,
	failFast bool,
	hooks DeferredBatchHooks,
) error {
	defer FinishDeferredOnPanic(ctx, deferred)
	slices.SortFunc(deferred, func(a, b DeferredBatchTarget) int { return a.Idx - b.Idx })
	if runCtx.Err() != nil {
		abortErr := xfrcore.FirstErr(context.Cause(runCtx), runCtx.Err())
		abortUnfinishedDeferredTargets(deferred, abortErr, hooks.OnFinish)
		return nil
	}
	var firstPromptErr error
	for _, grp := range GroupDeferredBatchTargets(deferred) {
		pErr := retryDeferredBatchGroup(ctx, runCtx, cancelRun, p, pp, targets, grp, failFast, hooks)
		firstPromptErr = xfrcore.FirstErr(firstPromptErr, pErr)
	}
	return firstPromptErr
}

//xops:syncclosure
func retryDeferredBatchGroup(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	targets []PreparedBatchTarget,
	group []DeferredBatchTarget,
	failFast bool,
	hooks DeferredBatchHooks,
) error {
	if runCtx.Err() != nil {
		abortErr := xfrcore.FirstErr(context.Cause(runCtx), runCtx.Err())
		abortUnfinishedDeferredTargets(group, abortErr, hooks.OnFinish)
		return nil
	}
	done := make([]bool, len(group))
	finishOne := func(i int, err error) {
		if done[i] || (group[i].Guard != nil && group[i].Guard.IsFinished()) {
			return
		}
		done[i] = true
		hooks.OnFinish(group[i], err)
	}
	promptErr := privpass.PromptSecret(runCtx, pp.Interaction, group[0].MethodLabel, "batch", func(passBox *secret.SecretBox) error {
		runDeferredBatchGroupSeq(ctx, runCtx, cancelRun, p, pp.PrivRemoteFS, targets, group, failFast, passBox, hooks, finishOne)
		return nil
	})
	if promptErr != nil {
		for i := range group {
			finishOne(i, promptErr)
		}
		if ShouldCancelAfterPromptErr(failFast, promptErr) {
			cancelRun(promptErr)
		}
	}
	return promptErr
}

func abortUnfinishedDeferredTargets(
	group []DeferredBatchTarget,
	abortErr error,
	onFinish func(d DeferredBatchTarget, runErr error),
) {
	for _, d := range group {
		if d.Guard == nil || !d.Guard.IsFinished() {
			onFinish(d, abortErr)
		}
	}
}

//xops:syncclosure
func runDeferredBatchGroupSeq(
	ctx, runCtx context.Context,
	cancelRun context.CancelCauseFunc,
	p *pool.Pool,
	privRemoteFS ports.PrivilegedRemoteFSPort,
	targets []PreparedBatchTarget,
	group []DeferredBatchTarget,
	failFast bool,
	//xops:borrowed
	passBox *secret.SecretBox,
	hooks DeferredBatchHooks,
	finishOne func(i int, err error),
) {
	for i := range group {
		if runCtx.Err() != nil {
			abortErr := xfrcore.FirstErr(context.Cause(runCtx), runCtx.Err())
			finishOne(i, abortErr)
			continue
		}
		err := runOneDeferredBatchTarget(ctx, runCtx, p, privRemoteFS, targets[group[i].Idx], &group[i], passBox, hooks, func(runErr error) {
			finishOne(i, runErr)
		})
		if failFast && err != nil {
			cancelRun(err)
		}
	}
}

//xops:syncclosure
func runOneDeferredBatchTarget(
	ctx, runCtx context.Context,
	p *pool.Pool,
	privRemoteFS ports.PrivilegedRemoteFSPort,
	t PreparedBatchTarget,
	d *DeferredBatchTarget,
	//xops:borrowed
	passBox *secret.SecretBox,
	hooks DeferredBatchHooks,
	onDone func(err error),
) error {
	if d.Guard == nil && hooks.EnsureGuard != nil {
		d.Guard = hooks.EnsureGuard(runCtx, *d, t)
		defer d.Guard.FinishOnPanic(ctx)
	}
	err := p.WithLease(runCtx, t.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
		return xfrcore.OpenRemoteFSOnLease(leaseCtx, privRemoteFS, lease, t.Priv, passBox, func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
			return hooks.OnExec(rfsCtx, *d, t, rfs)
		})
	})
	onDone(err)
	return err
}
