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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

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
			if probeErr := probeRelaySourceInLease(ctx, p, pp, req.SrcPlan, prep.SrcPriv, srcPass, srcIn.LoginFallbackOnly); probeErr != nil {
				return privpass.AttemptResult[struct{}]{ProbedMethod: prep.SrcPriv.StreamReq.Method(), Err: probeErr}
			}
			srcOpened = true
		}
		dstRes := privpass.Execute[struct{}](ctx, relayPrivSpec(
			pp,
			prep.DstPriv,
			prep.DstNodeID,
			dstHop,
		), func(dstPass *secret.SecretBox, dstIn privpass.AttemptInput) privpass.AttemptResult[struct{}] {
			openedSrc, err := openRelayPairInLease(ctx, p, pp, req, prep, srcPass, srcIn, dstPass, dstIn, &enteredFn, fn)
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

//xops:syncclosure
func probeRelaySourceInLease(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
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
		return xfrcore.OpenRemoteFSOnLeaseWithProbe(leaseCtx, pp.PrivRemoteFS, pp.ShellProbe, lease, srcPriv, srcEff, func(context.Context, ports.RemoteFSPort) error {
			return nil
		})
	})
}

//xops:syncclosure
func openRelayPairInLease(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	//xops:borrowed
	srcPass *secret.SecretBox,
	srcIn privpass.AttemptInput,
	//xops:borrowed
	dstPass *secret.SecretBox,
	dstIn privpass.AttemptInput,
	enteredFn *bool,
	fn func(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error,
) (bool, error) {
	var srcEff, dstEff *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(prep.SrcPriv.StreamReq.Method(), srcIn.LoginFallbackOnly) {
		srcEff = srcPass
	}
	if privpass.ShouldUseBoxForMethod(prep.DstPriv.StreamReq.Method(), dstIn.LoginFallbackOnly) {
		dstEff = dstPass
	}
	var srcOpened bool
	plans := []plan.SealedConnectionPlan{req.SrcPlan, req.DstPlan}
	err := p.WithMultiLease(ctx, plans, func(leaseCtx context.Context, leases []*pool.Lease) error {
		srcActualMethod := prep.SrcPriv.StreamReq.Method()
		var srcSubmitted bool
		var srcOnReady func(ports.PrivilegeMethod, bool)
		if srcIn.OnPrivReady != nil {
			srcOnReady = func(m ports.PrivilegeMethod, submitted bool) {
				srcActualMethod = m
				srcSubmitted = submitted
			}
		}
		return xfrcore.OpenRemoteFSOnLeaseWithProbeAndReady(leaseCtx, pp.PrivRemoteFS, pp.ShellProbe, leases[0], prep.SrcPriv, srcEff, srcOnReady, func(
			sCtx context.Context,
			srcRFS ports.RemoteFSPort,
		) error {
			srcOpened = true
			return xfrcore.OpenRemoteFSOnLeaseWithProbeAndReady(sCtx, pp.PrivRemoteFS, pp.ShellProbe, leases[1], prep.DstPriv, dstEff, dstIn.OnPrivReady, func(
				dCtx context.Context,
				dstRFS ports.RemoteFSPort,
			) error {
				if srcIn.OnPrivReady != nil {
					srcIn.OnPrivReady(srcActualMethod, srcSubmitted)
				}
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
	methods, nodes := collectDeferredBatchPromptMeta(targets, group)
	return privpass.PromptSecretBatch(ctx, pp.Interaction, methods, nodes, func(passBox *secret.SecretBox) error {
		for _, d := range group {
			t := targets[d.Idx]
			collectFn := makeCanonicalCollectFn(remoteDest, expandBase, pathSet, sent)
			if err := p.WithLease(ctx, t.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				return xfrcore.OpenRemoteFSOnLeaseWithProbe(leaseCtx, pp.PrivRemoteFS, pp.ShellProbe, lease, t.Priv, passBox, collectFn)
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
