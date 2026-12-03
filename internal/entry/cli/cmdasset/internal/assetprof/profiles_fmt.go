package assetprof

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ExecuteListProfiles 查询并渲染复用模板 Profile 列表（供 `hosts profiles list` 与 `hosts list --kind profiles` 共享）。
func ExecuteListProfiles(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, filterTag string, jsonOut bool) int {
	profiles, rev, err := fetchProfilesList(ctx, runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return RenderProfilesList(rt, rev, assetfmt.FilterProfilesByTag(profiles, filterTag), jsonOut)
}

func fetchProfilesList(ctx context.Context, runner clikit.SessionRunner) (profiles []inventory.Profile, rev engine.Revision, err error) {
	if pc, ok := runner.(clikit.InventoryProfileClient); ok {
		return pc.ListProfiles(ctx, engine.InventoryQueryRequest{})
	}
	invClient, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return nil, rev, err
	}
	snap, err := invClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return nil, rev, err
	}
	if !snap.IsValid() {
		return nil, snap.Revision(), nil
	}
	return snap.Graph().Profiles(), snap.Revision(), nil
}

// ExecuteGetProfile 查询并渲染单个复用模板 Profile 详情（供 `hosts profiles get` 与 `hosts get --kind profile` 共享）。
func ExecuteGetProfile(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, rawID string, jsonOut bool) int {
	pid, err := inventory.ParseProfileID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)), i18n.BoundStr("value", rawID)))
	}
	item, rev, err := fetchSingleProfile(ctx, runner, pid)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return RenderGetProfile(rt, rev, item, jsonOut)
}

func fetchSingleProfile(ctx context.Context, runner clikit.SessionRunner, pid inventory.ProfileID) (item inventory.Profile, rev engine.Revision, err error) {
	if pc, ok := runner.(clikit.InventoryProfileClient); ok {
		return pc.GetProfile(ctx, pid, engine.InventoryQueryRequest{})
	}
	invClient, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return item, rev, err
	}
	snap, err := invClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return item, rev, err
	}
	if snap.IsValid() {
		if p, found := snap.Graph().LookupProfile(pid); found {
			return p, snap.Revision(), nil
		}
	}
	return item, rev, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "profile "+pid.String())
}

// RenderProfilesList 输出复用模板列表的 JSON 或双语文本摘要。
func RenderProfilesList(rt *clikit.Runtime, rev engine.Revision, profiles []inventory.Profile, jsonOut bool) int {
	type view struct {
		OK       bool                `json:"ok"`
		Revision engine.Revision     `json:"revision"`
		Profiles []inventory.Profile `json:"profiles"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Profiles: profiles}, func(w io.Writer) {
		if len(profiles) == 0 {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIHostsProfilesEmpty))
			return
		}
		for _, p := range profiles {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIHostsProfileRow,
				i18n.BoundStr("id", p.ID().String()),
				i18n.BoundStr("identity", formatProfileIdentity(p.IdentityRef())),
				i18n.BoundStr("proxy", formatProfileProxy(p.Proxy())),
				i18n.BoundStr("privilege", formatProfilePrivilege(p.Privilege(), p.PrivilegePasswordRef())),
				i18n.BoundStr("tags", formatProfileTags(p.Tags())),
			))
		}
	})
}

// RenderGetProfile 输出单个复用模板详情的 JSON 或双语多行详情块。
func RenderGetProfile(rt *clikit.Runtime, rev engine.Revision, item inventory.Profile, jsonOut bool) int {
	type view struct {
		OK       bool              `json:"ok"`
		Revision engine.Revision   `json:"revision"`
		Profile  inventory.Profile `json:"profile"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Profile: item}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsProfileDetail,
			i18n.BoundStr("id", item.ID().String()),
			i18n.BoundStr("identity", formatProfileIdentity(item.IdentityRef())),
			i18n.BoundStr("proxy", formatProfileProxy(item.Proxy())),
			i18n.BoundStr("execution", formatProfileExecution(item.Execution())),
			i18n.BoundStr("privilege", formatProfilePrivilege(item.Privilege(), item.PrivilegePasswordRef())),
			i18n.BoundStr("tags", formatProfileTags(item.Tags())),
			i18n.BoundStr("description", formatOptionalText(item.Description())),
			i18n.BoundStr("revision", rev.String()),
		))
	})
}

// RenderProfileMutation 输出复用模板创建、更新或删除结果。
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
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			msgKey,
			i18n.BoundStr("id", id.String()),
			i18n.BoundStr("revision", res.Revision().String()),
			i18n.Str("durability", res.Durability().Status().String()),
		))
	})
}

// RenderDefaultIdentityResult 输出 `hosts set-default-identity` 设置或清空结果。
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
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		if id, ok := identOpt.Get(); ok {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIHostsDefaultIdentitySet,
				i18n.BoundStr("identity", id.String()),
				i18n.BoundStr("revision", res.Revision().String()),
				i18n.Str("durability", res.Durability().Status().String()),
			))
			return
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsDefaultIdentityCleared,
			i18n.BoundStr("revision", res.Revision().String()),
			i18n.Str("durability", res.Durability().Status().String()),
		))
	})
}

func formatProfileIdentity(opt algebraic.Option[inventory.IdentityID]) string {
	if id, ok := opt.Get(); ok {
		return id.String()
	}
	return "none"
}

func formatProfileProxy(route option.ProxyRoute) string {
	switch v := route.(type) {
	case *option.ProxyUnset, nil:
		return "none"
	case *option.ProxyDisabled:
		if v.IsJumpOnly() {
			return "jump=none"
		}
		return "disabled"
	case *option.ProxyJumpChain:
		hops := v.Hops().Slice()
		parts := make([]string, len(hops))
		for i, h := range hops {
			parts[i] = h.String()
		}
		return "jump:" + strings.Join(parts, ",")
	case *option.ProxyCommandSpec:
		return "command:" + v.Command().String()
	default:
		return "invalid"
	}
}

func formatProfileExecution(opt algebraic.Option[execution.LaunchProfile]) string {
	ep, ok := opt.Get()
	if !ok || !ep.IsValid() {
		return "none"
	}
	return ep.Dialect().String() + "/" + ep.LoginMode().String()
}

func formatProfilePrivilege(privOpt algebraic.Option[inventory.PrivilegePolicy], refOpt algebraic.Option[secret.Ref]) string {
	priv, ok := privOpt.Get()
	if !ok || !priv.IsValid() {
		return "none"
	}
	if ref, hasRef := refOpt.Get(); hasRef && ref.IsValid() {
		return priv.Method().String() + "(" + ref.String() + ")"
	}
	return priv.Method().String()
}

func formatProfileTags(tags []inventory.Tag) string {
	if len(tags) == 0 {
		return "none"
	}
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = t.String()
	}
	return strings.Join(parts, ",")
}

func formatOptionalText(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}
