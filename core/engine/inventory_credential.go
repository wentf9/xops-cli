package engine

import (
	"context"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func callInv[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*ucinv.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runOpStream(e, ctx, stream, func(c context.Context) (R, error) { return fn(e.inventory, c, arg) })
}
func callInvItemRev[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*ucinv.Service, context.Context, A) (R, Revision, error), arg A) (R, Revision, error) {
	type res struct {
		item R
		rev  Revision
	}
	out, err := runOpStream(e, ctx, stream, func(c context.Context) (res, error) {
		item, rev, fErr := fn(e.inventory, c, arg)
		return res{item, rev}, fErr
	})
	return out.item, out.rev, err
}
func callInvByID[ID, R any](e *Engine, ctx context.Context, fn func(*ucinv.Service, context.Context, ID, InventoryQueryRequest) (R, Revision, error), id ID, req InventoryQueryRequest) (R, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, func(s *ucinv.Service, c context.Context, q InventoryQueryRequest) (R, Revision, error) {
		return fn(s, c, id, q)
	}, req)
}
func callCred[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runCredOp(e, ctx, stream, func(c context.Context, svc *uccred.Service) (R, error) { return fn(svc, c, arg) })
}
func callCredErr[A any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A) error, arg A) error {
	return runCredOpErr(e, ctx, stream, func(c context.Context, svc *uccred.Service) error { return fn(svc, c, arg) })
}
func callCredBytesErr[A any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A, []byte) error, arg A, raw []byte) error {
	return runCredOpErr(e, ctx, stream, func(c context.Context, svc *uccred.Service) error { return fn(svc, c, arg, raw) })
}

//xops:syncclosure
func runCredOp[T any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context, *uccred.Service) (T, error)) (T, error) {
	defer closeStreamIfNonNil(stream)
	if e == nil || !e.initialized {
		return zeroVal[T](), ErrEngineNotInitialized
	}
	if e.credential == nil {
		return zeroVal[T](), ErrVaultUnavailable
	}
	return runOp(e, ctx, func(c context.Context) (T, error) { return fn(c, e.credential) })
}

//xops:syncclosure
func runCredOpErr(e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context, *uccred.Service) error) error {
	_, err := runCredOp(e, ctx, stream, func(c context.Context, svc *uccred.Service) (struct{}, error) { return struct{}{}, fn(c, svc) })
	return err
}

// GetInventorySnapshot / GetHost / LookupHost / GetIdentity / GetProfile / GetNode / ListHosts / ListIdentities / ListProfiles / ListNodes 暴露资产只读快照、单项与列表查询。
func (e *Engine) GetInventorySnapshot(ctx context.Context, req InventoryQueryRequest) (InventorySnapshot, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).GetSnapshot, req)
}
func (e *Engine) GetHost(ctx context.Context, id inventory.HostID, req InventoryQueryRequest) (inventory.Host, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).GetHost, id, req)
}

// LookupHost 经 CapInspect 鉴权按主机 ID 或 Host.Aliases 唯一索引查询主机资产。
func (e *Engine) LookupHost(ctx context.Context, idOrAlias string, req InventoryQueryRequest) (inventory.Host, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).LookupHost, idOrAlias, req)
}
func (e *Engine) GetIdentity(ctx context.Context, id inventory.IdentityID, req InventoryQueryRequest) (inventory.Identity, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).GetIdentity, id, req)
}
func (e *Engine) GetProfile(ctx context.Context, id inventory.ProfileID, req InventoryQueryRequest) (inventory.Profile, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).GetProfile, id, req)
}
func (e *Engine) GetNode(ctx context.Context, id inventory.NodeID, req InventoryQueryRequest) (inventory.Node, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).GetNode, id, req)
}

// LookupNode 经 CapInspect 鉴权按节点 ID 或 Node.Aliases 唯一索引查询托管节点资产。
func (e *Engine) LookupNode(ctx context.Context, idOrAlias string, req InventoryQueryRequest) (inventory.Node, Revision, error) {
	return callInvByID(e, ctx, (*ucinv.Service).LookupNode, idOrAlias, req)
}

// ResolveAssetRef 经 CapInspect 鉴权在指定命名空间（Node/Host/Identity/Profile）内将 ID 或别名归约为规范实体。
func (e *Engine) ResolveAssetRef(ctx context.Context, kind AssetKind, idOrAlias string, req InventoryQueryRequest) (ResolvedAsset, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, func(s *ucinv.Service, c context.Context, q InventoryQueryRequest) (ResolvedAsset, Revision, error) {
		return s.ResolveAssetRef(c, kind, idOrAlias, q)
	}, req)
}

// ResolveSelection 执行全仓唯一多目标选择、并集归约、标签聚合（Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags）与零 DNS 集合排除。
func (e *Engine) ResolveSelection(ctx context.Context, req SelectionRequest) (SelectionResult, error) {
	return callInv(e, ctx, nil, (*ucinv.Service).ResolveSelection, req)
}

func (e *Engine) ListHosts(ctx context.Context, req InventoryQueryRequest) ([]inventory.Host, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, (*ucinv.Service).ListHosts, req)
}
func (e *Engine) ListIdentities(ctx context.Context, req InventoryQueryRequest) ([]inventory.Identity, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, (*ucinv.Service).ListIdentities, req)
}
func (e *Engine) ListProfiles(ctx context.Context, req InventoryQueryRequest) ([]inventory.Profile, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, (*ucinv.Service).ListProfiles, req)
}
func (e *Engine) ListNodes(ctx context.Context, req InventoryQueryRequest) ([]inventory.Node, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, (*ucinv.Service).ListNodes, req)
}

// CreateHost / UpdateHost / DeleteHost / CreateIdentity / UpdateIdentity / DeleteIdentity / CreateProfile / UpdateProfile / UpsertProfile / DeleteProfile / SetDefaultIdentity / CreateNode / UpdateNode / DeleteNode 执行乐观并发 CAS 资产变更。
func (e *Engine) CreateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).CreateHost, req)
}
func (e *Engine) UpdateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpdateHost, req)
}
func (e *Engine) DeleteHost(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	return runDeleteAsset(e, ctx, req, inventory.ParseHostID, func(c context.Context, id inventory.HostID) (MutationResult, error) {
		return e.inventory.DeleteHost(c, ucinv.DeleteHostRequest{ID: id, ExpectedRevision: req.ExpectedRevision, ScopeSummary: req.ScopeSummary, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}
func (e *Engine) CreateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).CreateIdentity, req)
}
func (e *Engine) UpdateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpdateIdentity, req)
}
func (e *Engine) DeleteIdentity(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	return runDeleteAsset(e, ctx, req, inventory.ParseIdentityID, func(c context.Context, id inventory.IdentityID) (MutationResult, error) {
		return e.inventory.DeleteIdentity(c, ucinv.DeleteIdentityRequest{ID: id, ExpectedRevision: req.ExpectedRevision, DeleteUnusedSecrets: req.DeleteUnusedSecrets, RequireSecretsUnreferenced: req.RequireSecretsUnreferenced, ExtraPending: req.ExtraPending, ScopeSummary: req.ScopeSummary, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}
func (e *Engine) CreateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).CreateProfile, req)
}
func (e *Engine) UpdateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpdateProfile, req)
}
func (e *Engine) UpsertProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpsertProfile, req)
}
func (e *Engine) DeleteProfile(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	return runDeleteAsset(e, ctx, req, inventory.ParseProfileID, func(c context.Context, id inventory.ProfileID) (MutationResult, error) {
		return e.inventory.DeleteProfile(c, ucinv.DeleteProfileRequest{ID: id, ExpectedRevision: req.ExpectedRevision, DeleteUnusedSecrets: req.DeleteUnusedSecrets, RequireSecretsUnreferenced: req.RequireSecretsUnreferenced, ExtraPending: req.ExtraPending, ScopeSummary: req.ScopeSummary, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}

// SetDefaultIdentity 经 CapMutate 在单次 CAS 内设置或清空资产图默认兜底身份 inventory.default_identity（ADR-021）。
func (e *Engine) SetDefaultIdentity(ctx context.Context, req SetDefaultIdentityRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).SetDefaultIdentity, req)
}
func (e *Engine) CreateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).CreateNode, req)
}
func (e *Engine) UpdateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).UpdateNode, req)
}

// RenameNode 经 CapMutate（绑定 OldID）鉴权在单次 CAS 内原子重命名节点并级联更新下游引用。
func (e *Engine) RenameNode(ctx context.Context, req RenameNodeRequest) (RenameNodeResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).RenameNode, req)
}
func (e *Engine) DeleteNode(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	return runDeleteAsset(e, ctx, req, inventory.ParseNodeID, func(c context.Context, id inventory.NodeID) (MutationResult, error) {
		return e.inventory.DeleteNode(c, ucinv.DeleteNodeRequest{ID: id, ExpectedRevision: req.ExpectedRevision, DeleteUnusedSecrets: req.DeleteUnusedSecrets, RequireSecretsUnreferenced: req.RequireSecretsUnreferenced, ExtraPending: req.ExtraPending, ScopeSummary: req.ScopeSummary, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
	})
}

//xops:syncclosure
func runDeleteAsset[ID any](e *Engine, ctx context.Context, req DeleteAssetRequest, parse func(string) (ID, error), del func(context.Context, ID) (MutationResult, error)) (MutationResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (MutationResult, error) {
		id, err := parse(req.ID)
		if err != nil {
			return zeroVal[MutationResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return del(c, id)
	})
}

// ValidateDAG / CheckSecretReferences / InventoryDoctor / SupportedImportFormats / PlanImport / ApplyImport 暴露资产诊断、6 位置引用检查与统一离线导入/同步能力。
func (e *Engine) ValidateDAG(ctx context.Context, req InventoryQueryRequest) (inventory.DAGReport, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).ValidateDAG, req)
}
func (e *Engine) CheckSecretReferences(ctx context.Context, req SecretRefCheckRequest) ([]inventory.SecretReference, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).CheckSecretReferences, req)
}
func (e *Engine) InventoryDoctor(ctx context.Context, req InventoryDoctorRequest) (InventoryDoctorRep, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).Doctor, req)
}
func (e *Engine) SupportedImportFormats() []string {
	if e == nil || !e.initialized {
		return nil
	}
	return e.inventory.SupportedImportFormats()
}
func (e *Engine) PlanImport(ctx context.Context, req ImportRequest) (ImportPreview, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).PlanImport, toImportSourceReq(req))
}
func (e *Engine) ApplyImport(ctx context.Context, req ImportRequest) (ImportResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).ApplyImport, ucinv.ApplyImportRequest{Source: toImportSourceReq(req), ExpectedRevision: req.ExpectedRevision, DryRun: req.DryRun, ScopeSummary: req.ScopeSummary})
}
func toImportSourceReq(req ImportRequest) ucinv.ImportSourceRequest {
	return ucinv.ImportSourceRequest{
		Format: req.Format, SourceName: req.SourceName, Reader: req.Reader,
		FilePath: req.FilePath, FollowIncludes: req.FollowIncludes, SymlinkPolicy: req.SymlinkPolicy,
		SyncMode: req.SyncMode, SyncScope: req.SyncScope, MergePolicy: req.MergePolicy,
		Bundle: req.Bundle, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
	}
}

// EnrollEncryptedPrivateKeyIdentity / FromBytes / WithSecret 驱动加密私钥身份的原子 VaultSagaFSM 登记。
// 注意：交互式 CLI/TUI 入口应优先使用 EnrollEncryptedPrivateKeyIdentity（经 InteractionPort.PromptSecret 零明文留痕）；
// EnrollEncryptedPrivateKeyIdentityFromBytes 仅限非交互脚本/测试路径，调用方须在返回后尽快清零源切片。
func (e *Engine) EnrollEncryptedPrivateKeyIdentity(ctx context.Context, req EnrollEncryptedPrivateKeyRequest) (EnrollEncryptedPrivateKeyResult, error) {
	return callInv(e, ctx, req.OperationStream, (*ucinv.Service).EnrollEncryptedPrivateKeyIdentity, req)
}
func (e *Engine) EnrollEncryptedPrivateKeyIdentityFromBytes(ctx context.Context, req EnrollEncryptedPrivateKeyRequest, rawPassphrase []byte) (EnrollEncryptedPrivateKeyResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollEncryptedPrivateKeyResult, error) {
		return e.inventory.EnrollEncryptedPrivateKeyIdentityFromBytes(c, req, rawPassphrase)
	})
}
func (e *Engine) EnrollEncryptedPrivateKeyIdentityWithSecret(ctx context.Context, req EnrollEncryptedPrivateKeyRequest,
	//xops:borrowed
	passphrase *secret.SecretBox,
) (EnrollEncryptedPrivateKeyResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollEncryptedPrivateKeyResult, error) {
		return e.inventory.EnrollEncryptedPrivateKeyIdentityWithSecret(c, req, passphrase)
	})
}

// ControlledStores 返回已注入 VaultControlRouter 注册的受管凭据存储名列表（有序去重防御性副本）；
// 未初始化、已关闭或未配置凭据路由器时返回 nil。
func (e *Engine) ControlledStores() []string {
	if e == nil || !e.initialized || e.credential == nil || e.IsClosed() {
		return nil
	}
	return e.credential.ControlledStores()
}

// VaultStatus / VaultInit* / VaultUnlock* / VaultLock / VaultDoctor / FindSecretReferences / WithSecret / WithPromptedSecret / DeleteSecret / GC / VaultSaga / RotateSecret。
// 注意：交互式 CLI/TUI 入口应优先使用 *Interactive 与 WithPromptedSecret；*FromBytes 仅限非交互脚本/自动化桥接路径。
func (e *Engine) VaultStatus(ctx context.Context, req VaultOpRequest) (VaultStatus, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).Status, uccred.StatusRequest{Store: req.Store, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream})
}
func (e *Engine) VaultInit(ctx context.Context, req VaultOpRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	return runCredOpErr(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error { return svc.Init(c, req, pass) })
}
func (e *Engine) VaultInitFromBytes(ctx context.Context, req VaultOpRequest, rawPassphrase []byte) error {
	return callCredBytesErr(e, ctx, req.OperationStream, (*uccred.Service).InitFromBytes, req, rawPassphrase)
}
func (e *Engine) VaultInitWithKeyFile(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).InitWithKeyFile, req)
}
func (e *Engine) VaultInitInteractive(ctx context.Context, req InteractiveVaultOpRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).InitInteractive, req)
}
func (e *Engine) VaultUnlock(ctx context.Context, req VaultOpRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	return runCredOpErr(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error { return svc.Unlock(c, req, pass) })
}
func (e *Engine) VaultUnlockFromBytes(ctx context.Context, req VaultOpRequest, rawPassphrase []byte) error {
	return callCredBytesErr(e, ctx, req.OperationStream, (*uccred.Service).UnlockFromBytes, req, rawPassphrase)
}
func (e *Engine) VaultUnlockWithKeyFile(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).UnlockWithKeyFile, req)
}
func (e *Engine) VaultUnlockInteractive(ctx context.Context, req InteractiveVaultOpRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).UnlockInteractive, req)
}
func (e *Engine) VaultLock(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).Lock, req)
}
func (e *Engine) VaultDoctor(ctx context.Context, req VaultDoctorRequest) (CredentialDoctorRep, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).Doctor, req)
}
func (e *Engine) FindSecretReferences(ctx context.Context, req FindSecretReferencesRequest) ([]inventory.SecretReference, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).FindReferences, req)
}

// WithSecret 经门控鉴权在同步借用闭包内借出 *secret.SecretBox，退出后由 Vault 无条件清零。
//
//xops:syncclosure
//xops:borrowed
func (e *Engine) WithSecret(ctx context.Context, req WithSecretRequest, fn func(box *secret.SecretBox) error) error {
	defer closeStreamIfNonNil(req.OperationStream)
	if fn == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runCredOpErr(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error {
		return svc.WithSecret(c, req, func(box *secret.SecretBox) error { return fn(box) })
	})
}

// WithPromptedSecret 经门控鉴权后通过 InteractionPort.PromptSecret 在同步闭包内借出用户输入 *secret.SecretBox。
//
//xops:syncclosure
//xops:borrowed
func (e *Engine) WithPromptedSecret(ctx context.Context, prompt SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runCredOpErr(e, ctx, nil, func(c context.Context, svc *uccred.Service) error {
		return svc.WithPromptedSecret(c, prompt, func(box *secret.SecretBox) error { return fn(box) })
	})
}
func (e *Engine) DeleteSecret(ctx context.Context, req DeleteSecretRequest) error {
	return callCredErr(e, ctx, req.OperationStream, (*uccred.Service).DeleteSecret, req)
}
func (e *Engine) GCUnreferencedSecrets(ctx context.Context, req GCUnreferencedRequest) (GCUnreferencedResult, error) {
	return callCred(e, ctx, req.OperationStream, (*uccred.Service).GCUnreferencedSecrets, req)
}
func (e *Engine) ExecuteVaultSaga(ctx context.Context, req VaultSagaRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.ExecuteVaultSaga(c, req, newSecret)
	})
}
func (e *Engine) ExecuteVaultSagaFromBytes(ctx context.Context, req VaultSagaRequest, rawSecret []byte) (SagaResult, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.ExecuteVaultSagaFromBytes(c, req, rawSecret)
	})
}
func (e *Engine) ExecuteVaultSagaInteractive(ctx context.Context, req InteractiveVaultSagaRequest) (SagaResult, error) {
	return callCred(e, ctx, req.Saga.OperationStream, (*uccred.Service).ExecuteVaultSagaInteractive, req)
}
func (e *Engine) RotateSecret(ctx context.Context, req RotateSecretRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.RotateSecret(c, req, newSecret)
	})
}
func (e *Engine) RotateSecretInteractive(ctx context.Context, req InteractiveRotateSecretRequest) (SagaResult, error) {
	return callCred(e, ctx, req.Rotate.OperationStream, (*uccred.Service).RotateSecretInteractive, req)
}
