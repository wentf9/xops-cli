package cmdasset

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type enrollPasswordFlags struct {
	common    clikit.CommonFlags
	idRaw     string
	userRaw   string
	refRaw    string
	store     string
	desc      string
	tags      []inventory.Tag
	expRevRaw string
	replace   bool
}

// runVaultEnrollPassword 通过 ExecuteVaultSagaInteractive 交互式采集口令并原子写入密码认证 Identity（零明文 CLI 参数）。
func runVaultEnrollPassword(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseEnrollPasswordFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	req, err := buildEnrollPasswordSagaReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.ExecuteVaultSagaInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "enroll_password", res, err, jsonOut)
	})
}

func parseEnrollPasswordFlags(args []string) (enrollPasswordFlags, error) {
	var f enrollPasswordFlags
	err := assetfmt.ParseLongFlagsWithBool(args, &f.common, "replace", &f.replace, func(name, val, rawTok string) error {
		return applyEnrollPasswordFlag(name, val, rawTok, &f)
	})
	return f, err
}

func applyEnrollPasswordFlag(name, val, rawTok string, f *enrollPasswordFlags) error {
	switch name {
	case "id", "identity-id":
		f.idRaw = val
	case "user":
		f.userRaw = val
	case "ref":
		f.refRaw = val
	case "store":
		f.store = val
	case "desc", "description":
		f.desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildEnrollPasswordSagaReq(f enrollPasswordFlags) (engine.InteractiveVaultSagaRequest, error) {
	id, err := inventory.ParseIdentityID(f.idRaw)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	user, err := option.ParseUsername(f.userRaw)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
	}
	newRef, store, err := assetfmt.ParseTargetRefOrStore(f.refRaw, f.store)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollPassTitle, i18n.KeyInteractVaultEnrollPassPrompt, id.String())
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	return engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			NewRef:           newRef,
			TargetStore:      store,
			ExpectedRevision: expRev,
			ScopeSummary:     "enroll password identity " + id.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, ref secret.Ref) (inventory.Graph, error) {
				return upsertPasswordIdentityInGraph(snap.Graph(), id, user, ref, f.desc, f.tags, f.replace)
			},
		},
	}, nil
}

// upsertPasswordIdentityInGraph 在资产图快照中原子新增或替换密码认证 Identity，并完整保留 Profiles、DefaultIdentity、SyncSource 与 KnownStores。
func upsertPasswordIdentityInGraph(
	g inventory.Graph,
	id inventory.IdentityID,
	user option.Username,
	ref secret.Ref,
	desc string,
	tags []inventory.Tag,
	replace bool,
) (out inventory.Graph, err error) {
	auth, aErr := inventory.NewAuthPassword(ref)
	if aErr != nil {
		return out, aErr
	}
	idents := g.Identities()
	matchIdx := -1
	var preservedSync algebraic.Option[inventory.SyncSource]
	for i, existing := range idents {
		if existing.ID() == id {
			if !replace {
				return out, i18n.EF(engine.ErrAlreadyExists, i18n.KeyCLIVaultIdentityExists, i18n.BoundStr("id", id.String()))
			}
			matchIdx = i
			preservedSync = existing.SyncSource()
			break
		}
	}
	ident, iErr := inventory.NewIdentity(inventory.IdentitySpec{
		ID: id, User: user, Auth: auth, Description: desc, Tags: tags, SyncSource: preservedSync,
	})
	if iErr != nil {
		return out, iErr
	}
	if matchIdx >= 0 {
		idents[matchIdx] = ident
	} else {
		idents = append(idents, ident)
	}
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           g.Nodes(),
		KnownStores:     g.KnownStores(),
	})
}

type setNodePrivFlags struct {
	common    clikit.CommonFlags
	nodeRaw   string
	refRaw    string
	store     string
	expRevRaw string
}

// runVaultSetNodePrivilege 通过 ExecuteVaultSagaInteractive 交互式采集提权密码并原子绑定至目标 Node。
func runVaultSetNodePrivilege(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseSetNodePrivFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	rawNodeID, err := inventory.ParseNodeID(f.nodeRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--node"), i18n.BoundStr("value", f.nodeRaw)))
	}
	if _, err := buildSetNodePrivSagaReq(f, rawNodeID); err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		canonNodeID, rErr := assetfmt.ResolveVaultTargetNodeID(ctx, runner, rawNodeID)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		req, bErr := buildSetNodePrivSagaReq(f, canonNodeID)
		if bErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, bErr)
		}
		res, err := client.ExecuteVaultSagaInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "set_node_privilege", res, err, jsonOut)
	})
}

func parseSetNodePrivFlags(args []string) (setNodePrivFlags, error) {
	var f setNodePrivFlags
	err := assetfmt.ParseValueLongFlags(args, &f.common, func(name, val, rawTok string) error {
		switch name {
		case "node", "node-id":
			f.nodeRaw = val
		case "ref":
			f.refRaw = val
		case "store":
			f.store = val
		case "expected-revision":
			f.expRevRaw = val
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
		}
		return nil
	})
	return f, err
}

func buildSetNodePrivSagaReq(f setNodePrivFlags, nodeID inventory.NodeID) (engine.InteractiveVaultSagaRequest, error) {
	newRef, store, err := assetfmt.ParseTargetRefOrStore(f.refRaw, f.store)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultNodePrivTitle, i18n.KeyInteractVaultNodePrivPrompt, nodeID.String())
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	return engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			NodeID:           nodeID.String(),
			NewRef:           newRef,
			TargetStore:      store,
			ExpectedRevision: expRev,
			ScopeSummary:     "set privilege secret for node " + nodeID.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, ref secret.Ref) (inventory.Graph, error) {
				return bindNodePrivilegeInGraph(snap.Graph(), nodeID, ref)
			},
		},
	}, nil
}

// bindNodePrivilegeInGraph 在资产图快照中原子更新目标 Node 的提权密码引用，并完整保留 Profiles、DefaultIdentity、可选 IdentityRef 与 SyncSource。
func bindNodePrivilegeInGraph(g inventory.Graph, nodeID inventory.NodeID, ref secret.Ref) (out inventory.Graph, err error) {
	nodes := g.Nodes()
	for i, existing := range nodes {
		if existing.ID() != nodeID && !assetresolve.NodeHasAlias(existing, nodeID.String()) {
			continue
		}
		updated, nErr := inventory.NewNode(inventory.NodeSpec{
			ID:                   existing.ID(),
			HostRef:              existing.HostRef(),
			IdentityRef:          existing.IdentityRef(),
			Profiles:             existing.Profiles(),
			Aliases:              existing.Aliases(),
			Tags:                 existing.Tags(),
			Proxy:                existing.Proxy(),
			Execution:            existing.Execution(),
			Options:              existing.Options(),
			Privilege:            existing.Privilege(),
			PrivilegePasswordRef: algebraic.Some(ref),
			Origin:               existing.Origin(),
			SyncSource:           existing.SyncSource(),
			Description:          existing.Description(),
		})
		if nErr != nil {
			return out, nErr
		}
		nodes[i] = updated
		return inventory.NewGraph(inventory.GraphSpec{
			Hosts:           g.Hosts(),
			Identities:      g.Identities(),
			Profiles:        g.Profiles(),
			DefaultIdentity: g.DefaultIdentity(),
			Nodes:           nodes,
			KnownStores:     g.KnownStores(),
		})
	}
	return out, i18n.EF(engine.ErrNotFound, i18n.KeyCLIVaultNodeNotFound, i18n.BoundStr("id", nodeID.String()))
}
