package xfrrelay

import (
	"context"
	"errors"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

// WithRelayRemoteFS 在池租约外按确定性嵌套序（src 外包 dst）借用提权口令
// （含 sudo/doas 登录密码自动复用与按需交互提示），再经 WithMultiLease 打开双端 RemoteFSPort；
// 当源端处于可重试试探轮次（srcIn.WillRetryOnAuth）且目的端为 PrivilegePromptForce 时，
// 先独立探通源端再决定是否提示目的端口令，严格保证 src -> dst 弹窗顺序且每端至多提示一次；
// 一旦进入数据流回调 fn 即置位不可重试。
//
//xops:syncclosure
func WithRelayRemoteFS(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	fn func(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error,
) error {
	srcHop, _ := req.SrcPlan.Target()
	dstHop, _ := req.DstPlan.Target()
	var enteredFn bool
	srcRes := privpass.Execute[struct{}](ctx, relayPrivSpec(pp, prep.SrcPriv, prep.SrcNodeID, srcHop), func(srcPass *secret.SecretBox, srcIn privpass.AttemptInput) privpass.AttemptResult[struct{}] {
		var srcOpened bool
		if srcIn.WillRetryOnAuth && NeedsBatchInteractivePrompt(prep.DstPriv) {
			if probeErr := probeRelaySourceInLease(ctx, p, pp.PrivRemoteFS, req.SrcPlan, prep.SrcPriv, srcPass, srcIn.LoginFallbackOnly); probeErr != nil {
				return privpass.AttemptResult[struct{}]{ProbedMethod: prep.SrcPriv.StreamReq.Method(), Err: probeErr}
			}
			srcOpened = true
		}
		dstRes := privpass.Execute[struct{}](ctx, relayPrivSpec(pp, prep.DstPriv, prep.DstNodeID, dstHop), func(dstPass *secret.SecretBox, dstIn privpass.AttemptInput) privpass.AttemptResult[struct{}] {
			openedSrc, err := openRelayPairInLease(ctx, p, pp.PrivRemoteFS, req, prep, srcPass, srcIn.LoginFallbackOnly, dstPass, dstIn.LoginFallbackOnly, &enteredFn, fn)
			if openedSrc {
				srcOpened = true
			}
			return privpass.AttemptResult[struct{}]{ProbedMethod: prep.DstPriv.StreamReq.Method(), Unretryable: enteredFn || !openedSrc, Err: err}
		})
		return privpass.AttemptResult[struct{}]{ProbedMethod: prep.SrcPriv.StreamReq.Method(), Unretryable: enteredFn || srcOpened, Err: dstRes.Err}
	})
	return srcRes.Err
}

func relayPrivSpec(pp xfrcore.PrivilegePorts, priv xfrcore.ResolvedTransferPrivilege, nodeID string, hop plan.HopSpec) privpass.Spec {
	if !priv.Active {
		return privpass.Spec{
			Sources:        privpass.CredentialSources{TargetHop: hop},
			NonInteractive: true,
		}
	}
	return privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: priv.PasswordRef,
			PromptMode: priv.PromptMode,
			TargetHop:  hop,
		},
		NonInteractive:     priv.NonInteractive,
		AllowLoginFallback: privpass.MethodAllowsLoginFallback(priv.StreamReq.Method()),
		MethodLabel:        priv.MethodLabel,
		NodeID:             nodeID,
		Vault:              pp.Vault,
		Interaction:        pp.Interaction,
	}
}

// probeRelaySourceInLease 在不触发目的端显式弹窗的前提下，单独借用源端连接池租约探通源端提权通道并立即释放；
// 若源端缺密或隐式登录密码被拒，则提前返回错误交由外层 privpass 先提示源端口令。
//
//xops:syncclosure
func probeRelaySourceInLease(
	ctx context.Context,
	p *pool.Pool,
	privRemoteFS ports.PrivilegedRemoteFSPort,
	srcPlan plan.SealedConnectionPlan,
	srcPriv xfrcore.ResolvedTransferPrivilege,
	//xops:borrowed
	srcPass *secret.SecretBox,
	srcLoginOnly bool,
) error {
	var srcEff *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(srcPriv.StreamReq.Method(), srcLoginOnly) {
		srcEff = srcPass
	}
	return p.WithLease(ctx, srcPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		return xfrcore.OpenRemoteFSOnLease(leaseCtx, privRemoteFS, lease, srcPriv, srcEff, func(context.Context, ports.RemoteFSPort) error {
			return nil
		})
	})
}

//xops:syncclosure
func openRelayPairInLease(
	ctx context.Context,
	p *pool.Pool,
	privRemoteFS ports.PrivilegedRemoteFSPort,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	//xops:borrowed
	srcPass *secret.SecretBox,
	srcLoginOnly bool,
	//xops:borrowed
	dstPass *secret.SecretBox,
	dstLoginOnly bool,
	enteredFn *bool,
	fn func(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error,
) (bool, error) {
	var srcEff, dstEff *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(prep.SrcPriv.StreamReq.Method(), srcLoginOnly) {
		srcEff = srcPass
	}
	if privpass.ShouldUseBoxForMethod(prep.DstPriv.StreamReq.Method(), dstLoginOnly) {
		dstEff = dstPass
	}
	var srcOpened bool
	plans := []plan.SealedConnectionPlan{req.SrcPlan, req.DstPlan}
	err := p.WithMultiLease(ctx, plans, func(leaseCtx context.Context, leases []*pool.Lease) error {
		return xfrcore.OpenRemoteFSOnLease(leaseCtx, privRemoteFS, leases[0], prep.SrcPriv, srcEff, func(sCtx context.Context, srcRFS ports.RemoteFSPort) error {
			srcOpened = true
			return xfrcore.OpenRemoteFSOnLease(sCtx, privRemoteFS, leases[1], prep.DstPriv, dstEff, func(dCtx context.Context, dstRFS ports.RemoteFSPort) error {
				*enteredFn = true
				return fn(dCtx, srcRFS, dstRFS)
			})
		})
	})
	if err != nil && prep.SharedHop && errors.Is(err, pool.ErrPoolCapacityExceeded) {
		return srcOpened, domi18n.WrapS(pool.ErrPoolCapacityExceeded, err, domi18n.KeyUCTransferRelayHopCapacity)
	}
	return srcOpened, err
}

// CanonicalizeBatchTargets 在 Round-2 路径规范化阶段遍历批量 SCP 目标：
//   - 非强制交互目标先在 PromptSecret 闭包之外执行（复用显式/登录密码与免密通道，需交互目标收集至延迟队列）；
//   - 强制交互（PrivilegePromptForce）与按需延迟目标统一按 privpass.PromptGroup 确定性分组（PromptGroupUser 先于 PromptGroupTarget），
//     每组单次 PromptSecret 顺序完成，避免 SecretBox 跨认证域混用或在不需口令目标上滞留。
func CanonicalizeBatchTargets(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	remoteDest pathalg.RemotePath,
	targets []PreparedBatchTarget,
	expandBase string,
	pathSet map[string]struct{},
	sent remotecanon.Sentinels,
) error {
	nonForced, forcedGroups := PartitionForcedBatchTargets(targets)
	promptTargets := AppendForcedBatchTargets(nil, forcedGroups)
	for _, idx := range nonForced {
		t := targets[idx]
		collectFn := makeCanonicalCollectFn(remoteDest, expandBase, pathSet, sent)
		res := xfrcore.WithResolvedRemoteFSPolicy(ctx, p, pp, t.Plan, t.Priv, t.NodeID.String(), true, collectFn)
		if res.NeedsPromptRetry {
			promptTargets = append(promptTargets, DeferredBatchTarget{Idx: idx, MethodLabel: res.MethodLabel, Group: res.RetryGroup})
			continue
		}
		if res.Err != nil {
			return res.Err
		}
	}
	slices.SortFunc(promptTargets, func(a, b DeferredBatchTarget) int { return a.Idx - b.Idx })
	for _, grp := range GroupDeferredBatchTargets(promptTargets) {
		if err := canonicalizeDeferredGroup(ctx, p, pp, remoteDest, targets, grp, expandBase, pathSet, sent); err != nil {
			return err
		}
	}
	return nil
}

func canonicalizeDeferredGroup(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	remoteDest pathalg.RemotePath,
	targets []PreparedBatchTarget,
	group []DeferredBatchTarget,
	expandBase string,
	pathSet map[string]struct{},
	sent remotecanon.Sentinels,
) error {
	return privpass.PromptSecret(ctx, pp.Interaction, group[0].MethodLabel, "batch", func(passBox *secret.SecretBox) error {
		for _, d := range group {
			t := targets[d.Idx]
			collectFn := makeCanonicalCollectFn(remoteDest, expandBase, pathSet, sent)
			if err := p.WithLease(ctx, t.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				return xfrcore.OpenRemoteFSOnLease(leaseCtx, pp.PrivRemoteFS, lease, t.Priv, passBox, collectFn)
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func makeCanonicalCollectFn(
	remoteDest pathalg.RemotePath,
	expandBase string,
	pathSet map[string]struct{},
	sent remotecanon.Sentinels,
) func(context.Context, ports.RemoteFSPort) error {
	return func(leaseCtx context.Context, rfs ports.RemoteFSPort) error {
		res, rErr := remotecanon.ResolveCanonicalList(leaseCtx, rfs, []pathalg.RemotePath{remoteDest}, expandBase, nil, sent)
		for _, p := range res {
			pathSet[p] = struct{}{}
		}
		return rErr
	}
}
