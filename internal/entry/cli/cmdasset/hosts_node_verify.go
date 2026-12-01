package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type nodeBundleSpec struct {
	hasBundle bool
	host      inventory.Host
	identity  inventory.Identity
	nodeReq   engine.NodeMutationRequest
}

func buildNodeOrBundleSpec(f nodeUpsertFlags) (nodeBundleSpec, error) {
	hasAddr := strings.TrimSpace(f.addrRaw) != ""
	hasUser := strings.TrimSpace(f.userRaw) != ""
	if hasAddr != hasUser {
		return nodeBundleSpec{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	if !hasAddr {
		nodeReq, err := buildNodeMutationReq(f)
		return nodeBundleSpec{nodeReq: nodeReq}, err
	}
	if strings.TrimSpace(f.hostRaw) == "" && strings.TrimSpace(f.idRaw) != "" {
		f.hostRaw = "host-" + strings.TrimSpace(f.idRaw)
	}
	if strings.TrimSpace(f.identRaw) == "" && strings.TrimSpace(f.idRaw) != "" {
		f.identRaw = "id-" + strings.TrimSpace(f.idRaw)
	}
	nodeReq, err := buildNodeMutationReq(f)
	if err != nil {
		return nodeBundleSpec{}, err
	}
	ep, err := netaddr.ParseEndpoint(f.addrRaw)
	if err != nil {
		return nodeBundleSpec{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
	}
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: nodeReq.Node.HostRef(), Endpoint: ep, Description: f.desc, Tags: f.tags,
	})
	if err != nil {
		return nodeBundleSpec{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	user, err := option.ParseUsername(f.userRaw)
	if err != nil {
		return nodeBundleSpec{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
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
		return nodeBundleSpec{}, err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: nodeReq.Node.IdentityRef(), User: user, Auth: auth, Description: f.desc, Tags: f.tags,
	})
	if err != nil {
		return nodeBundleSpec{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return nodeBundleSpec{hasBundle: true, host: host, identity: ident, nodeReq: nodeReq}, nil
}

// executeNodeBundleOrVerify 分派单次 CAS 三实体包写入与 `--verify` 首连实测验证后原子入库（ADR-020）。
func executeNodeBundleOrVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	spec nodeBundleSpec,
	verify bool,
	jsonOut bool,
) int {
	enrollClient, err := assetfmt.RequireInventoryEnrollClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if !verify {
		res, mErr := enrollClient.UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
			Host:                     spec.host,
			Identity:                 spec.identity,
			Node:                     spec.nodeReq.Node,
			ExpectedRevision:         spec.nodeReq.ExpectedRevision,
			GCUnreferencedOldSecrets: spec.nodeReq.GCUnreferencedOldSecrets,
		})
		if mErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
		}
		return assetfmt.RenderMutationResult(rt, "upsert_managed_node_bundle", res, jsonOut)
	}
	pendingReq := engine.PendingEnrollmentRequest{
		Node:             spec.nodeReq.Node,
		ExpectedRevision: spec.nodeReq.ExpectedRevision,
		ScopeSummary:     "verify add-node " + spec.nodeReq.Node.ID().String(),
	}
	if spec.hasBundle {
		pendingReq.Host = algebraic.Some(spec.host)
		pendingReq.Identity = algebraic.Some(spec.identity)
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
