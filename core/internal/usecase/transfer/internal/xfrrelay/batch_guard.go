package xfrrelay

import (
	"cmp"
	"context"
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

type BatchNodeStreamGuard struct {
	clock     ports.Clock
	startedAt time.Time
	emitter   *xfrcore.Emitter
	stream    *events.OperationStream
	finished  atomic.Bool
}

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

func (g *BatchNodeStreamGuard) Emitter() *xfrcore.Emitter {
	if g == nil {
		return nil
	}
	return g.emitter
}

func (g *BatchNodeStreamGuard) StartedAt() time.Time {
	if g == nil {
		return time.Time{}
	}
	return g.startedAt
}

func (g *BatchNodeStreamGuard) IsFinished() bool {
	return g == nil || g.finished.Load()
}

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

func (g *BatchNodeStreamGuard) FinishOnPanic(ctx context.Context) {
	if g == nil || !g.finished.CompareAndSwap(false, true) {
		return
	}
	g.emitter.EmitCompleted(ctx, g.startedAt, gate.ErrOperationPanicked)
	if g.stream != nil {
		g.stream.Close()
	}
}

type DeferredBatchTarget struct {
	Idx         int
	Guard       *BatchNodeStreamGuard
	MethodLabel string
	Group       privpass.PromptGroup
}

func NeedsBatchInteractivePrompt(p xfrcore.ResolvedTransferPrivilege) bool {
	return p.Active && p.PromptMode == ports.PrivilegePromptForce && p.PasswordRef.IsNone() && !p.NonInteractive
}

type ForcedBatchGroup struct {
	Group       privpass.PromptGroup
	MethodLabel string
	Indices     []int
}

func PartitionForcedBatchTargets(targets []PreparedBatchTarget) ([]int, []ForcedBatchGroup) {
	var nonForced, forcedIdx []int
	for i, t := range targets {
		if !NeedsBatchInteractivePrompt(t.Priv) {
			nonForced = append(nonForced, i)
			continue
		}
		forcedIdx = append(forcedIdx, i)
	}
	buckets := privpass.PartitionByPromptGroup(forcedIdx, func(idx int) privpass.PromptGroup {
		return privpass.PromptGroupForMethod(targets[idx].Priv.StreamReq.Method())
	})
	order := [...]privpass.PromptGroup{
		privpass.PromptGroupUser,
		privpass.PromptGroupTarget,
		privpass.PromptGroupUnknown,
	}
	groups := make([]ForcedBatchGroup, 0, len(order))
	for i, grp := range order {
		if len(buckets[i]) > 0 {
			groups = append(groups, ForcedBatchGroup{
				Group:       grp,
				MethodLabel: targets[buckets[i][0]].Priv.MethodLabel,
				Indices:     buckets[i],
			})
		}
	}
	return nonForced, groups
}

func ShouldCancelAfterPromptErr(failFast bool, err error) bool {
	return privpass.ShouldCancelAfterPromptErr(failFast, err)
}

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

type DeferredBatchHooks struct {
	EnsureGuard func(ctx context.Context, d DeferredBatchTarget, t PreparedBatchTarget) *BatchNodeStreamGuard
	OnExec      func(rfsCtx context.Context, d DeferredBatchTarget, t PreparedBatchTarget, rfs ports.RemoteFSPort) error
	OnFinish    func(d DeferredBatchTarget, runErr error)
}

func FinishDeferredOnPanic(ctx context.Context, deferred []DeferredBatchTarget) {
	for _, d := range deferred {
		d.Guard.FinishOnPanic(ctx)
	}
}

func GroupDeferredBatchTargets(deferred []DeferredBatchTarget) [][]DeferredBatchTarget {
	return privpass.NonEmptyPromptGroups(deferred, func(d DeferredBatchTarget) privpass.PromptGroup { return d.Group })
}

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
		abortErr := cmp.Or(context.Cause(runCtx), runCtx.Err())
		abortUnfinishedDeferredTargets(deferred, abortErr, hooks.OnFinish)
		return nil
	}
	var firstPromptErr error
	for _, grp := range GroupDeferredBatchTargets(deferred) {
		pErr := retryDeferredBatchGroup(ctx, runCtx, cancelRun, p, pp, targets, grp, failFast, hooks)
		firstPromptErr = cmp.Or(firstPromptErr, pErr)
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
		abortErr := cmp.Or(context.Cause(runCtx), runCtx.Err())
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
	methods, nodes := collectDeferredBatchPromptMeta(targets, group)
	promptErr := privpass.PromptSecretBatch(runCtx, pp.Interaction, methods, nodes, func(passBox *secret.SecretBox) error {
		runDeferredBatchGroupSeq(ctx, runCtx, cancelRun, p, pp, targets, group, failFast, passBox, hooks, finishOne)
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

func collectDeferredBatchPromptMeta(targets []PreparedBatchTarget, group []DeferredBatchTarget) (methods, labels []string) {
	methods = make([]string, 0, len(group))
	labels = make([]string, 0, len(group))
	for _, d := range group {
		method := d.MethodLabel
		if d.Idx >= 0 && d.Idx < len(targets) {
			hop, _ := targets[d.Idx].Plan.Target()
			labels = append(labels, privpass.FormatHopTarget(hop, targets[d.Idx].NodeID.String()))
			if method == "" {
				method = targets[d.Idx].Priv.MethodLabel
			}
		}
		methods = append(methods, method)
	}
	return methods, labels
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
	pp xfrcore.PrivilegePorts,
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
			abortErr := cmp.Or(context.Cause(runCtx), runCtx.Err())
			finishOne(i, abortErr)
			continue
		}
		err := runOneDeferredBatchTarget(ctx, runCtx, p, pp, targets[group[i].Idx], &group[i], passBox, hooks, func(runErr error) {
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
	pp xfrcore.PrivilegePorts,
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
		return xfrcore.OpenRemoteFSOnLeaseWithProbe(leaseCtx, pp.PrivRemoteFS, pp.ShellProbe, lease, t.Priv, passBox, func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
			return hooks.OnExec(rfsCtx, *d, t, rfs)
		})
	})
	onDone(err)
	return err
}
