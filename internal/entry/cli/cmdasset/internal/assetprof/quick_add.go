package assetprof

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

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

const maxDerivedQuickAddIDLen = 110

type quickAddFlags struct {
	common    clikit.CommonFlags
	idRaw     string
	identRaw  string
	profiles  []inventory.ProfileID
	tags      []inventory.Tag
	aliases   []inventory.Alias
	desc      string
	expRevRaw string
	verify    bool
	auth      AuthMethodFlags
	pos       []string
}

// RunHostsQuickAdd 执行 `xops hosts quick-add [options] [user@]host[:port]` 低摩擦快捷建档命令（ADR-021 R-B7）。
func RunHostsQuickAdd(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	f, err := parseQuickAddFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	draft, err := buildQuickAddDraft(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return executeQuickAdd(ctx, rt, runner, draft, f.verify, jsonOut)
	})
}

func executeQuickAdd(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	draft assetresolve.NodeUpsertDraft,
	verify bool,
	jsonOut bool,
) int {
	enrollClient, err := assetfmt.RequireInventoryEnrollClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if verify {
		return executeQuickAddVerify(ctx, rt, runner, enrollClient, draft, jsonOut)
	}
	var invClient clikit.InventoryClient
	if draft.IdentID.IsSome() && !draft.HasInlineIdentity {
		if invClient, err = assetfmt.RequireInventoryClient(runner); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
	}
	req, err := assetresolve.PrepareBundleUpsertRequest(ctx, runner, invClient, draft, false)
	if err != nil {
		return failQuickAddErr(rt, jsonOut, err)
	}
	res, err := enrollClient.UpsertManagedNodeBundle(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return renderQuickAddResult(rt, draft, res, jsonOut)
}

func executeQuickAddVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	enrollClient clikit.InventoryEnrollClient,
	draft assetresolve.NodeUpsertDraft,
	jsonOut bool,
) int {
	pendingReq, err := assetresolve.PreparePendingEnrollmentRequest(ctx, runner, draft)
	if err != nil {
		return failQuickAddErr(rt, jsonOut, err)
	}
	res, err := enrollClient.WithPendingEnrollment(ctx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
			return enrollClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
		}); prErr != nil {
			return prErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderVerifyEnrollResult(rt, res, jsonOut)
}

func failQuickAddErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	if errors.Is(err, clikit.ErrUsage) {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	return rt.Fail(clikit.ExitGeneral, jsonOut, err)
}

func renderQuickAddResult(rt *clikit.Runtime, draft assetresolve.NodeUpsertDraft, res engine.MutationResult, jsonOut bool) int {
	type view struct {
		OK         bool                                   `json:"ok"`
		Action     string                                 `json:"action"`
		NodeID     inventory.NodeID                       `json:"node_id"`
		HostID     inventory.HostID                       `json:"host_id"`
		IdentityID algebraic.Option[inventory.IdentityID] `json:"identity_id,omitzero"`
		Profiles   []inventory.ProfileID                  `json:"profiles,omitzero"`
		Revision   engine.Revision                        `json:"revision,omitzero"`
		Durability engine.DurabilityOutcome               `json:"durability,omitzero"`
	}
	v := view{
		OK: true, Action: "quick_add",
		NodeID: draft.RawTargetID, HostID: draft.RawHostID,
		IdentityID: draft.IdentID, Profiles: draft.Profiles,
		Revision: res.Revision(), Durability: res.Durability(),
	}
	loc := rt.Loc()
	identDisplay := loc.T(i18n.KeyCLIHostsIdentityInherited)
	if id, ok := draft.IdentID.Get(); ok {
		identDisplay = id.String()
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsQuickAdded,
			i18n.BoundStr("node", draft.RawTargetID.String()),
			i18n.BoundStr("host", draft.RawHostID.String()),
			i18n.BoundStr("identity", identDisplay),
			i18n.BoundStr("revision", res.Revision().String()),
		))
	})
}

func parseQuickAddFlags(args []string) (quickAddFlags, error) {
	var f quickAddFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			return applyQuickAddLongFlag(cur, tok, &f)
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}

func applyQuickAddLongFlag(cur *clikit.FlagCursor, tok string, f *quickAddFlags) error {
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	if name == "verify" {
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.verify = v
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyQuickAddFlagValue(name, val, tok, f)
}

func applyQuickAddFlagValue(name, val, rawTok string, f *quickAddFlags) error {
	switch name {
	case "id", "name":
		f.idRaw = val
	case "identity":
		f.identRaw = val
	case "profile", "profiles":
		return ParseProfileIDsCSV("--"+name, val, &f.profiles)
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "alias", "aliases":
		return assetfmt.ParseAliasesCSV("--"+name, val, &f.aliases)
	case "desc", "description":
		f.desc = val
	case "expected-revision":
		f.expRevRaw = val
	default:
		return applyQuickAddAuthFlag(name, val, rawTok, &f.auth)
	}
	return nil
}

func applyQuickAddAuthFlag(name, val, rawTok string, auth *AuthMethodFlags) error {
	switch name {
	case "auth-kind":
		auth.AuthKind = val
	case "password-ref":
		auth.PassRefRaw = val
	case "key-path":
		auth.KeyPaths = append(auth.KeyPaths, val)
	case "cert-path":
		auth.CertPaths = append(auth.CertPaths, val)
	case "passphrase-ref":
		auth.Passphrase = val
	case "key-fingerprint":
		auth.KeyFP = val
	case "agent-spec":
		auth.AgentSpec = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildQuickAddDraft(f quickAddFlags) (assetresolve.NodeUpsertDraft, error) {
	if len(f.pos) == 0 {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddMissingTarget)
	}
	if len(f.pos) > 1 {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", f.pos[1]))
	}
	userOpt, ep, err := parseQuickAddTarget(f.pos[0])
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	hasIdent := strings.TrimSpace(f.identRaw) != ""
	hasAuth := hasQuickAddInlineAuth(f.auth)
	if hasIdent && (userOpt.IsSome() || hasAuth) {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddIdentityConflict)
	}
	if !userOpt.IsSome() && hasAuth {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	nodeID, err := resolveQuickAddNodeID(f.idRaw, ep)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	hostID, err := inventory.ParseHostID("host-" + nodeID.String())
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "HostID"), i18n.BoundStr("value", "host-"+nodeID.String()))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	draft := assetresolve.NodeUpsertDraft{
		RawTargetID:      nodeID,
		RawHostID:        hostID,
		Profiles:         f.profiles,
		ExplicitProfiles: len(f.profiles) > 0,
		Aliases:          f.aliases,
		Tags:             f.tags,
		Proxy:            option.NewProxyUnset(),
		Description:      f.desc,
		ExpectedRevision: expRev,
		HasBundle:        true,
		InlineEndpoint:   ep,
	}
	if err := populateQuickAddIdentity(f, nodeID, userOpt, &draft); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	if err := assetresolve.ValidateCreateDraft(draft); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	return draft, nil
}

func populateQuickAddIdentity(f quickAddFlags, nodeID inventory.NodeID, userOpt algebraic.Option[option.Username], draft *assetresolve.NodeUpsertDraft) error {
	if strings.TrimSpace(f.identRaw) != "" {
		identID, err := inventory.ParseIdentityID(f.identRaw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", f.identRaw))
		}
		draft.IdentID = algebraic.Some(identID)
		draft.ExplicitIdent = true
		return nil
	}
	user, hasUser := userOpt.Get()
	if !hasUser {
		return nil
	}
	identID, err := inventory.ParseIdentityID("id-" + nodeID.String())
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", "id-"+nodeID.String()))
	}
	authFlags := f.auth
	authFlags.AuthKind = strings.ToLower(strings.TrimSpace(authFlags.AuthKind))
	if authFlags.AuthKind == "" {
		authFlags.AuthKind = "agent"
	}
	auth, err := BuildAuthMethod(authFlags)
	if err != nil {
		return err
	}
	draft.IdentID = algebraic.Some(identID)
	draft.ExplicitIdent = true
	draft.HasInlineIdentity = true
	draft.InlineUser = user
	draft.InlineAuth = auth
	return nil
}

func parseQuickAddTarget(raw string) (userOpt algebraic.Option[option.Username], ep netaddr.Endpoint, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsFunc(trimmed, unicode.IsSpace) {
		return algebraic.None[option.Username](), ep, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddInvalidTarget, i18n.BoundStr("target", raw))
	}
	hostPart := trimmed
	if atIdx := strings.IndexByte(trimmed, '@'); atIdx >= 0 {
		if strings.Count(trimmed, "@") > 1 || atIdx == 0 || atIdx == len(trimmed)-1 {
			return algebraic.None[option.Username](), ep, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddInvalidTarget, i18n.BoundStr("target", raw))
		}
		u, uErr := option.ParseUsername(trimmed[:atIdx])
		if uErr != nil {
			return algebraic.None[option.Username](), ep, i18n.WrapS(clikit.ErrUsage, uErr, i18n.KeyCLIHostsQuickAddInvalidTarget, i18n.BoundStr("target", raw))
		}
		userOpt = algebraic.Some(u)
		hostPart = trimmed[atIdx+1:]
	}
	ep, err = netaddr.ParseEndpoint(hostPart)
	if err != nil {
		return algebraic.None[option.Username](), ep, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIHostsQuickAddInvalidTarget, i18n.BoundStr("target", raw))
	}
	return userOpt, ep, nil
}

func resolveQuickAddNodeID(rawID string, ep netaddr.Endpoint) (id inventory.NodeID, err error) {
	if strings.TrimSpace(rawID) != "" {
		id, err = inventory.ParseNodeID(rawID)
		if err != nil {
			return id, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", rawID))
		}
		return id, nil
	}
	derived := deriveQuickAddNodeID(ep)
	id, err = inventory.ParseNodeID(derived)
	if err != nil {
		return id, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "NodeID"), i18n.BoundStr("value", derived))
	}
	return id, nil
}

func deriveQuickAddNodeID(ep netaddr.Endpoint) string {
	host := strings.ToLower(strings.TrimSpace(ep.Host().String()))
	portSuffix := ""
	if p := ep.Port(); p != 0 && p != 22 {
		portSuffix = "-" + strconv.Itoa(int(p))
	}
	if !inventory.IsBareIPLiteral(host) {
		cand := trimDerivedID(host, portSuffix)
		if _, err := inventory.ParseNodeID(cand); err == nil {
			return cand
		}
	}
	var b strings.Builder
	b.WriteString("node-")
	prevDash := true
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	sanitized := strings.TrimRight(b.String(), "-")
	return trimDerivedID(sanitized, portSuffix)
}

func trimDerivedID(base, suffix string) string {
	maxBase := maxDerivedQuickAddIDLen - len(suffix)
	if maxBase > 0 && len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], ".-")
	}
	return base + suffix
}

func hasQuickAddInlineAuth(a AuthMethodFlags) bool {
	return strings.TrimSpace(a.AuthKind) != "" ||
		strings.TrimSpace(a.PassRefRaw) != "" ||
		strings.TrimSpace(a.Passphrase) != "" ||
		strings.TrimSpace(a.KeyFP) != "" ||
		strings.TrimSpace(a.AgentSpec) != "" ||
		len(a.KeyPaths) > 0 ||
		len(a.CertPaths) > 0
}
