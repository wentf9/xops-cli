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
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const maxDerivedQuickAddIDLen = 110

type quickAddFlags struct {
	common    clikit.CommonFlags
	idRaw     string
	userRaw   string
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

func RunHostsAdd(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	spec := assetfmt.HostsLeafSpec("add")
	f, err := parseQuickAddFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	draft, err := buildQuickAddDraft(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return executeQuickAdd(ctx, rt, clients, draft, f.auth, f.verify, jsonOut)
	})
}

type bundleUpsertClient interface {
	UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
}

var _ bundleUpsertClient = (*engine.InventoryFacade)(nil)

func executeQuickAdd(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	authFlags AuthMethodFlags,
	verify bool,
	jsonOut bool,
) int {
	if draft.HasInlineIdentity && ShouldEnrollPasswordInteractive(authFlags, rt, jsonOut) {
		return ExecuteNodeBundlePasswordEnroll(ctx, rt, clients, draft, BundleEnrollOptions{
			TargetStore: authFlags.Store, Verify: verify, QuickAdd: true, JSONOut: jsonOut,
		})
	}
	var code int
	if verify {
		pendingClient, err := clikit.RequireCap[assetresolve.PendingEnrollmentClient](clients.Inventory, "PendingEnrollmentClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		code = executeQuickAddVerify(ctx, rt, clients, pendingClient, draft, jsonOut)
	} else {
		nodesClient, err := clikit.RequireCap[bundleUpsertClient](clients.Inventory, "NodeMutationClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		readClient, _ := clikit.OptionalCap[assetresolve.InventoryReadClient](clients.Inventory)
		req, err := assetresolve.PrepareBundleUpsertRequest(ctx, clients, readClient, draft, false)
		if err != nil {
			return failQuickAddErr(rt, jsonOut, err)
		}
		res, err := nodesClient.UpsertManagedNodeBundle(ctx, req)
		if err != nil {
			return failQuickAddEngineErr(rt, jsonOut, err)
		}
		code = renderQuickAddResult(rt, draft, res, jsonOut)
	}
	if code == clikit.ExitOK && draft.HasInlineIdentity && ShouldHintPasswordPrompt(authFlags, rt, jsonOut) {
		WritePasswordPromptNonTTYHint(rt, jsonOut)
	}
	return code
}

func executeQuickAddVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	pendingClient assetresolve.PendingEnrollmentClient,
	draft assetresolve.NodeUpsertDraft,
	jsonOut bool,
) int {
	pendingReq, err := assetresolve.PreparePendingEnrollmentRequest(ctx, clients, draft)
	if err != nil {
		return failQuickAddErr(rt, jsonOut, err)
	}
	res, err := pendingClient.WithPendingEnrollment(ctx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
			return pendingClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
		}); prErr != nil {
			return prErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	})
	if err != nil {
		return failQuickAddEngineErr(rt, jsonOut, err)
	}
	return assetfmt.RenderVerifyEnrollResult(rt, res, jsonOut)
}

func failQuickAddEngineErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	code := rt.Fail(clikit.ExitGeneral, jsonOut, err)
	if !jsonOut && domi18n.HasErrorID(err, domi18n.KeyInventoryNodeNoEffectiveIdentity) {
		_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(rt.Loc().T(i18n.KeyCLIHintHostsAddIdentity)))
	}
	return code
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
	shortRev := termkit.ShortRevision(res.Revision().String())
	if shortRev == "" {
		shortRev = "-"
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLIHostsQuickAdded,
			i18n.BoundStr("node", draft.RawTargetID.String()),
			i18n.BoundStr("host", draft.RawHostID.String()),
			i18n.BoundStr("identity", identDisplay),
			i18n.BoundStr("revision", shortRev),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		assetview.WriteDurabilityWarningIfUncertain(loc, st, w, res.Durability())
	})
}

func parseQuickAddFlags(spec cliflag.CommandSpec, args []string) (quickAddFlags, error) {
	var f quickAddFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		return applyQuickAddOccurrence(occ, &f)
	})
	f.pos = pos
	return f, err
}

func applyQuickAddOccurrence(occ cliflag.Occurrence, f *quickAddFlags) error {
	if applyAuthMethodOccurrence(occ, &f.auth, false) {
		return nil
	}
	switch occ.ID {
	case "verify":
		f.verify = occ.BoolVal
	case "id":
		f.idRaw = occ.Value
	case "user":
		f.userRaw = occ.Value
	case "identity":
		f.identRaw = occ.Value
	case "profile":
		return ParseProfileIDsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.profiles)
	case "tag":
		return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.tags)
	case "alias":
		return assetfmt.ParseAliasesCSV(clikit.OccFlagLabel(occ), occ.Value, &f.aliases)
	case "desc":
		f.desc = occ.Value
	case "expected-revision":
		f.expRevRaw = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func buildQuickAddDraft(f quickAddFlags) (assetresolve.NodeUpsertDraft, error) {
	posName, targetRaw, err := splitQuickAddPositional(f.pos)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	userOpt, ep, err := parseQuickAddTarget(targetRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	userOpt, err = resolveQuickAddUser(userOpt, f.userRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	if err := validateQuickAddIdentityFlags(f, userOpt.IsSome()); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	idRaw, aliases, err := applyQuickAddPositionalName(posName, f.idRaw, f.aliases)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	nodeID, err := resolveQuickAddNodeID(idRaw, ep)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	derivedHost := inventory.FormatBoundedDerivedID("host-", nodeID.String())
	hostID, err := inventory.ParseHostID(derivedHost)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "HostID"), i18n.BoundStr("value", derivedHost))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	draft := assetresolve.NodeUpsertDraft{
		RawTargetID: nodeID, RawHostID: hostID,
		Profiles: f.profiles, ExplicitProfiles: len(f.profiles) > 0,
		Aliases: aliases, Tags: f.tags, Proxy: option.NewProxyUnset(),
		Description: f.desc, ExpectedRevision: expRev, HasBundle: true, InlineEndpoint: ep,
	}
	if err := populateQuickAddIdentity(f, nodeID, userOpt, &draft); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	if err := assetresolve.ValidateCreateDraft(draft); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	return draft, nil
}

func splitQuickAddPositional(pos []string) (posName, targetRaw string, err error) {
	switch len(pos) {
	case 0:
		return "", "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddMissingTarget)
	case 1:
		return "", pos[0], nil
	case 2:
		posName = strings.TrimSpace(pos[0])
		if posName == "" {
			return "", "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddMissingTarget)
		}
		return posName, pos[1], nil
	default:
		return "", "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[2]))
	}
}

func resolveQuickAddUser(targetUser algebraic.Option[option.Username], userRaw string) (algebraic.Option[option.Username], error) {
	trimmed := strings.TrimSpace(userRaw)
	if trimmed == "" {
		return targetUser, nil
	}
	if targetUser.IsSome() {
		return algebraic.None[option.Username](), i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags,
			i18n.Str("flag_a", "user@host"), i18n.Str("flag_b", "--user"),
		)
	}
	u, err := option.ParseUsername(trimmed)
	if err != nil {
		return algebraic.None[option.Username](), i18n.WrapS(
			clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue,
			i18n.Str("flag", "--user"), i18n.BoundStr("value", userRaw),
		)
	}
	return algebraic.Some(u), nil
}

func validateQuickAddIdentityFlags(f quickAddFlags, hasUser bool) error {
	hasIdent := strings.TrimSpace(f.identRaw) != ""
	hasAuth := hasQuickAddInlineAuth(f.auth)
	if hasIdent && (hasUser || hasAuth) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsQuickAddIdentityConflict)
	}
	if !hasUser && hasAuth {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	return nil
}

func applyQuickAddPositionalName(posName, idRaw string, aliases []inventory.Alias) (string, []inventory.Alias, error) {
	if posName == "" {
		return idRaw, aliases, nil
	}
	if strings.TrimSpace(idRaw) == "" {
		return posName, aliases, nil
	}
	if strings.EqualFold(posName, strings.TrimSpace(idRaw)) {
		return idRaw, aliases, nil
	}
	al, err := inventory.ParseAlias(posName)
	if err != nil {
		return "", nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "Alias"), i18n.BoundStr("value", posName))
	}
	return idRaw, append([]inventory.Alias{al}, aliases...), nil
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
	derivedIdent := inventory.FormatBoundedDerivedID("id-", nodeID.String())
	identID, err := inventory.ParseIdentityID(derivedIdent)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", derivedIdent))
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
		strings.TrimSpace(a.Store) != "" ||
		a.PromptOnly ||
		a.Enroll ||
		strings.TrimSpace(a.Passphrase) != "" ||
		strings.TrimSpace(a.KeyFP) != "" ||
		strings.TrimSpace(a.AgentSpec) != "" ||
		len(a.KeyPaths) > 0 ||
		len(a.CertPaths) > 0
}
