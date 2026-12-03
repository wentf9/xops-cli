package credential

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) runEffectWriteNew(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	newSecret *secret.SecretBox,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	err := s.vault.PutAndVerify(ctx, ref, newSecret)
	if err == nil {
		return fsm.VaultInputWriteNewResult(fsm.SideEffectSucceeded, "")
	}
	rs.causeErr = err
	return fsm.VaultInputWriteNewResult(credutil.ClassifyVaultWriteError(err), err.Error())
}

func (s *Service) runEffectVerifyReadback(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	expected *secret.SecretBox,
	verifyNewRef NewSecretVerifier,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	matched := false
	err := s.vault.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
		matched = got.IsValid() && got.Equal(expected)
		return nil
	})
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputReadbackResult(credutil.ClassifyReadbackError(err), false, err.Error())
	}
	if !matched {
		rs.causeErr = ports.ErrSecretVerifyFailed
		return fsm.VaultInputReadbackResult(fsm.SideEffectSucceeded, false, "readback secret mismatch")
	}
	if verifyNewRef != nil {
		if vErr := verifyNewRef(ctx, ref); vErr != nil {
			rs.causeErr = vErr
			return fsm.VaultInputReadbackResult(credutil.ClassifyVerifyHookError(vErr), false, vErr.Error())
		}
	}
	return fsm.VaultInputReadbackResult(fsm.SideEffectSucceeded, true, "")
}

// CommitGraphCAS 执行 InventoryStore.CommitCAS 并按失败关闭法则规范分类持久化状态（供 credential 与 inventory 统一复用）：
// DurabilityCommitted 若伴随非空错误或缺少有效 Revision，强制降级为 DurabilityOutcomeUnknown，杜绝误判成功或误删旧凭据
// （薄转发至 credutil.CommitGraphCAS）。
func CommitGraphCAS(
	ctx context.Context,
	store ports.InventoryStore,
	baseRev ports.Revision,
	nextGraph inventory.Graph,
) (status fsm.DurabilityStatus, newRev ports.Revision, out ports.DurabilityOutcome, reason string, err error) {
	return credutil.CommitGraphCAS(ctx, store, baseRev, nextGraph)
}

func (s *Service) runEffectCommitConfigCAS(
	ctx context.Context,
	newRef secret.Ref,
	req VaultSagaRequest,
	baseline gate.AuthorizedBaseline,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, "load snapshot failed: "+err.Error())
	}
	if expRev, hasExp := req.ExpectedRevision.Get(); hasExp && !snap.Revision().Equal(expRev) {
		rs.causeErr = ports.ErrRevisionConflict
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, "expected revision mismatch")
	}
	nextGraph, err := s.buildNextSagaGraph(ctx, snap, newRef, req.MutateGraph)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, err.Error())
	}
	// 在任意 VaultSaga 配置 CAS 落盘前机械执行物理图差分闭包与外层授权基线守恒复核，
	// 拦截时返回 DurabilityNotApplied 驱动状态机进入 CompensateDeleteNew 零孤儿补偿。
	if err := credutil.CheckGraphMutationBaseline(snap.Graph(), nextGraph, nil, baseline); err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, err.Error())
	}
	status, rev, out, reason, commitErr := CommitGraphCAS(ctx, s.store, snap.Revision(), nextGraph)
	if out.IsValid() {
		rs.durability = algebraic.Some(out)
	}
	if rev.IsValid() {
		rs.revision = algebraic.Some(rev)
	}
	if commitErr != nil {
		rs.causeErr = commitErr
	}
	return fsm.VaultInputCommitCASResult(status, reason)
}

// buildNextSagaGraph 在执行 req.MutateGraph 前后统一接入服务级权威 KnownStores 解析、校验与归一化，
// 确保所有 ExecuteVaultSaga* 路径（含显式空 KnownStores、混合多库与未登记存储）均与 inventory 写路径一致 fail-closed。
func (s *Service) buildNextSagaGraph(
	ctx context.Context,
	snap ports.InventorySnapshot,
	newRef secret.Ref,
	mutate GraphMutator,
) (inventory.Graph, error) {
	knownStores, authoritative, err := s.resolveAuthoritativeKnownStores(ctx, snap.Graph().KnownStores())
	if err != nil {
		return zeroVal[inventory.Graph](), err
	}
	mutateSnap := snap
	if authoritative {
		mutateSnap = credutil.PrepareMutateSnapshot(snap, knownStores)
	}
	nextGraph, err := mutate(ctx, mutateSnap, newRef)
	if err != nil {
		return zeroVal[inventory.Graph](), err
	}
	if authoritative {
		return credutil.EnforceGraphKnownStores(nextGraph, knownStores)
	}
	return nextGraph, nil
}

func (s *Service) runEffectCheckOldRefs(
	ctx context.Context,
	oldRef secret.Ref,
	extraPending []inventory.PendingSecretRef,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputOldRefsResult(false, 0, err.Error())
	}
	pending, err := s.collectPendingRefs(extraPending)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputOldRefsResult(false, 0, err.Error())
	}
	refs := snap.Graph().FindSecretReferences(oldRef, pending...)
	return fsm.VaultInputOldRefsResult(true, len(refs), "")
}

func (s *Service) runEffectDeleteVaultSecret(
	ctx context.Context,
	ref secret.Ref,
	build func(fsm.SideEffectOutcome, string) (fsm.VaultSagaInput, error),
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	err := s.vault.Delete(ctx, ref)
	// Saga 补偿删新凭据与后置删旧凭据的后置条件均为「目标条目不存在」：ErrSecretNotFound 幂等视为已满足。
	if err == nil || errors.Is(err, ports.ErrSecretNotFound) {
		return build(fsm.SideEffectSucceeded, "")
	}
	if rs.causeErr == nil {
		rs.causeErr = err
	} else {
		rs.causeErr = errors.Join(rs.causeErr, err)
	}
	return build(credutil.ClassifyVaultDeleteError(err), err.Error())
}
