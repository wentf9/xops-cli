package assetprof

import (
	"context"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type profileReadClient interface {
	GetProfile(ctx context.Context, id inventory.ProfileID, req engine.InventoryQueryRequest) (inventory.Profile, engine.Revision, error)
	ListProfiles(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Profile, engine.Revision, error)
}

var _ profileReadClient = (*engine.InventoryFacade)(nil)

func ExecuteListProfiles(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, filterTag string, wide, jsonOut bool) int {
	profiles, rev, err := fetchProfilesList(ctx, clients)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return RenderProfilesList(rt, rev, assetfmt.FilterProfilesByTag(profiles, filterTag), wide, jsonOut)
}

func fetchProfilesList(ctx context.Context, clients clikit.EngineClients) (profiles []inventory.Profile, rev engine.Revision, err error) {
	invClient, err := clikit.RequireCap[profileReadClient](clients.Inventory, "ProfileClient")
	if err != nil {
		return nil, rev, err
	}
	return invClient.ListProfiles(ctx, engine.InventoryQueryRequest{})
}

func ExecuteGetProfile(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, rawID string, jsonOut bool) int {
	pid, err := inventory.ParseProfileID(rawID)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)),
				i18n.BoundStr("value", rawID),
			),
		)
	}
	item, rev, err := fetchSingleProfile(ctx, clients, pid)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return RenderGetProfile(rt, rev, item, jsonOut)
}

func fetchSingleProfile(ctx context.Context, clients clikit.EngineClients, pid inventory.ProfileID) (item inventory.Profile, rev engine.Revision, err error) {
	invClient, err := clikit.RequireCap[profileReadClient](clients.Inventory, "ProfileClient")
	if err != nil {
		return item, rev, err
	}
	return invClient.GetProfile(ctx, pid, engine.InventoryQueryRequest{})
}

func RenderProfilesList(rt *clikit.Runtime, rev engine.Revision, profiles []inventory.Profile, wide, jsonOut bool) int {
	return assetview.RenderProfilesList(rt, rev, profiles, wide, jsonOut)
}

func RenderGetProfile(rt *clikit.Runtime, rev engine.Revision, item inventory.Profile, jsonOut bool) int {
	return assetview.RenderGetProfile(rt, rev, item, jsonOut)
}

func RenderProfileMutation(rt *clikit.Runtime, action string, msgKey domi18n.MessageID, id inventory.ProfileID, res engine.MutationResult, jsonOut bool) int {
	type view struct {
		OK              bool                     `json:"ok"`
		Action          string                   `json:"action"`
		ProfileID       inventory.ProfileID      `json:"profile_id"`
		Revision        engine.Revision          `json:"revision,omitzero"`
		Durability      engine.DurabilityOutcome `json:"durability,omitzero"`
		DeletedSecrets  []secret.Ref             `json:"deleted_secrets,omitzero"`
		RetainedSecrets []engine.RetainedSecret  `json:"retained_secrets,omitzero"`
	}
	v := view{
		OK: true, Action: action, ProfileID: id,
		Revision: res.Revision(), Durability: res.Durability(),
		DeletedSecrets: res.DeletedSecrets(), RetainedSecrets: res.RetainedSecrets(),
	}
	loc := rt.Loc()
	shortRev := termkit.ShortRevision(res.Revision().String())
	if shortRev == "" {
		shortRev = "-"
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			msgKey,
			i18n.BoundStr("id", id.String()),
			i18n.BoundStr("revision", shortRev),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		assetview.WriteDurabilityWarningIfUncertain(loc, st, w, res.Durability())
	})
}

func RenderDefaultIdentityResult(rt *clikit.Runtime, identOpt algebraic.Option[inventory.IdentityID], res engine.MutationResult, jsonOut bool) int {
	action := "clear_default_identity"
	if identOpt.IsSome() {
		action = "set_default_identity"
	}
	type view struct {
		OK              bool                                   `json:"ok"`
		Action          string                                 `json:"action"`
		DefaultIdentity algebraic.Option[inventory.IdentityID] `json:"default_identity,omitzero"`
		Revision        engine.Revision                        `json:"revision,omitzero"`
		Durability      engine.DurabilityOutcome               `json:"durability,omitzero"`
	}
	v := view{OK: true, Action: action, DefaultIdentity: identOpt, Revision: res.Revision(), Durability: res.Durability()}
	loc := rt.Loc()
	shortRev := termkit.ShortRevision(res.Revision().String())
	if shortRev == "" {
		shortRev = "-"
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		var line string
		if id, ok := identOpt.Get(); ok {
			line = loc.T(
				i18n.KeyCLIHostsDefaultIdentitySet,
				i18n.BoundStr("identity", id.String()),
				i18n.BoundStr("revision", shortRev),
			)
		} else {
			line = loc.T(
				i18n.KeyCLIHostsDefaultIdentityCleared,
				i18n.BoundStr("revision", shortRev),
			)
		}
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		assetview.WriteDurabilityWarningIfUncertain(loc, st, w, res.Durability())
	})
}
