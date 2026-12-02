package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func buildNodeOrBundleDraft(f nodeUpsertFlags, isUpdate bool) (assetresolve.NodeUpsertDraft, error) {
	hasAddr := strings.TrimSpace(f.addrRaw) != ""
	hasUser := strings.TrimSpace(f.userRaw) != ""
	if hasAddr != hasUser {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	var newIDOpt algebraic.Option[inventory.NodeID]
	if strings.TrimSpace(f.newIDRaw) != "" {
		nid, err := inventory.ParseNodeID(f.newIDRaw)
		if err != nil {
			return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--new-id"), i18n.BoundStr("value", f.newIDRaw))
		}
		newIDOpt = algebraic.Some(nid)
	}
	explicitHost := strings.TrimSpace(f.hostRaw) != ""
	explicitIdent := strings.TrimSpace(f.identRaw) != ""
	if hasAddr {
		fillDefaultInlineRefs(&f, newIDOpt, explicitHost, explicitIdent)
	}
	draft, err := buildNodeBaseDraft(f)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	draft.NewID = newIDOpt
	draft.ExplicitHost = explicitHost
	draft.ExplicitIdent = explicitIdent
	if hasAddr {
		if err := populateInlineBundleDraft(f, &draft); err != nil {
			return assetresolve.NodeUpsertDraft{}, err
		}
	}
	if !isUpdate {
		if err := assetresolve.ValidateCreateDraft(draft); err != nil {
			return assetresolve.NodeUpsertDraft{}, err
		}
	}
	return draft, nil
}

func fillDefaultInlineRefs(f *nodeUpsertFlags, newIDOpt algebraic.Option[inventory.NodeID], explicitHost, explicitIdent bool) {
	effID := strings.TrimSpace(f.idRaw)
	if nid, ok := newIDOpt.Get(); ok {
		effID = nid.String()
	}
	if effID == "" {
		return
	}
	if !explicitHost {
		f.hostRaw = "host-" + effID
	}
	if !explicitIdent {
		f.identRaw = "id-" + effID
	}
}

func populateInlineBundleDraft(f nodeUpsertFlags, draft *assetresolve.NodeUpsertDraft) error {
	ep, err := netaddr.ParseEndpoint(f.addrRaw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
	}
	user, err := option.ParseUsername(f.userRaw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
	}
	authKind := strings.ToLower(strings.TrimSpace(f.authKind))
	if authKind == "" {
		authKind = "agent"
	}
	auth, err := buildAuthMethod(identityUpsertFlags{
		authKind: authKind, passRefRaw: f.passRefRaw, keyPaths: f.keyPaths,
		certPaths: f.certPaths, passphrase: f.passphrase, keyFP: f.keyFP, agentSpec: f.agentSpec,
	})
	if err != nil {
		return err
	}
	draft.HasBundle = true
	draft.InlineEndpoint = ep
	draft.InlineUser = user
	draft.InlineAuth = auth
	return nil
}

// executeNodeBundleOrVerify 分派单次 CAS 三实体包写入、`update-node` 重命名/共享实体保护与 `--verify` 首连实测入库（ADR-020）。
func executeNodeBundleOrVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
	verify bool,
	jsonOut bool,
) int {
	enrollClient, err := assetfmt.RequireInventoryEnrollClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if !verify {
		var invClient clikit.InventoryClient
		if isUpdate {
			if invClient, err = assetfmt.RequireInventoryClient(runner); err != nil {
				return rt.Fail(clikit.ExitGeneral, jsonOut, err)
			}
		}
		req, gErr := assetresolve.PrepareBundleUpsertRequest(ctx, runner, invClient, draft, isUpdate)
		if gErr != nil {
			return failAssetMutationErr(rt, jsonOut, gErr)
		}
		res, mErr := enrollClient.UpsertManagedNodeBundle(ctx, req)
		if mErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
		}
		return assetfmt.RenderMutationResult(rt, "upsert_managed_node_bundle", res, jsonOut)
	}
	pendingReq, pReqErr := assetresolve.PreparePendingEnrollmentRequest(ctx, runner, draft)
	if pReqErr != nil {
		return failAssetMutationErr(rt, jsonOut, pReqErr)
	}
	res, pErr := enrollClient.WithPendingEnrollment(ctx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
			return enrollClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
		}); prErr != nil {
			return prErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	})
	if pErr != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, pErr)
	}
	return assetfmt.RenderVerifyEnrollResult(rt, res, jsonOut)
}
