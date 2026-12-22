package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	maxTableRowProfiles       = 8
	enrollPlaceholderStore    = "xops-enroll-tmp"
	enrollPlaceholderItemPref = "p-"
)

type tableBundleInput struct {
	format              string
	cols                tablecodec.ColumnMap
	rows                [][]string
	encoding            string
	transcoded          bool
	selectedSheet       string
	otherSheets         []string
	defaultPort         uint16
	syncKey             string
	originFile          string
	tabOpts             ports.TabularImportOptions
	allowPasswordEnroll bool
}

type tableRowIdentityDecision struct {
	identRef      algebraic.Option[inventory.IdentityID]
	ident         algebraic.Option[inventory.Identity]
	preferProfile bool
	enrollSecret  *ports.PasswordEnrollSecret
}

func mapTableCodecErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, tablecodec.ErrPlaintextSecretForbidden):
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, domi18n.WrapSentinel(ErrPlaintextSecretForbidden, err))
	case errors.Is(err, tablecodec.ErrXLSUnsupported):
		return domi18n.WrapSentinel(ports.ErrUnsupported, err)
	case errors.Is(err, tablecodec.ErrSheetNotFound):
		return domi18n.WrapSentinel(ports.ErrNotFound, err)
	case errors.Is(err, tablecodec.ErrInvalidXLSX):
		return domi18n.WrapSentinel(ports.ErrCorruptData, err)
	case errors.Is(err, tablecodec.ErrInvalidTable):
		if errors.Is(err, ports.ErrInvalidArgument) {
			return domi18n.WrapSentinel(ports.ErrInvalidArgument, domi18n.WrapSentinel(ErrInvalidCSV, err))
		}
		return domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidCSV, err))
	case errors.Is(err, tablecodec.ErrInvalidEncoding):
		return domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidCSV, err))
	default:
		return err
	}
}

func buildBundleFromTable(in tableBundleInput) (inventory.ImportBundle, error) {
	in.allowPasswordEnroll = false
	payload, err := buildBundleAndSecretsFromTable(in)
	if err != nil {
		payload.Clear()
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	if len(payload.Secrets) > 0 {
		payload.Clear()
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ErrPlaintextSecretForbidden, i18n.KeyHostStoreTablePasswordColHint, i18n.Str("column", "password"))
	}
	return payload.Bundle, nil
}

func buildEnrollmentPayloadFromTable(in tableBundleInput) (payload ports.PasswordEnrollmentPayload, err error) {
	in.allowPasswordEnroll = true
	return buildBundleAndSecretsFromTable(in)
}

func buildBundleAndSecretsFromTable(in tableBundleInput) (payload ports.PasswordEnrollmentPayload, err error) {
	spec := inventory.ImportBundleSpec{
		SourceFormat: in.format,
		Hosts:        make([]inventory.Host, 0, len(in.rows)),
		Identities:   make([]inventory.Identity, 0, len(in.rows)),
		Nodes:        make([]inventory.Node, 0, len(in.rows)),
	}
	var secrets []ports.PasswordEnrollSecret
	defer func() {
		if err != nil {
			for i := range secrets {
				secrets[i].Clear()
			}
		}
	}()
	appendTableMetaWarnings(&spec, in)
	usedIDs := preallocateTableNodeIDs(in.cols, in.rows)
	pwSeq := 0
	for rowIdx, rec := range in.rows {
		if err = validateTableRowWidth(in.format, in.cols, rec, rowIdx+1); err != nil {
			return payload, err
		}
		h, idOpt, n, preferProf, secOpt, rErr := decodeTableRow(&spec, in, rec, rowIdx+1, usedIDs, &pwSeq)
		if rErr != nil {
			return payload, rErr
		}
		spec.Hosts = append(spec.Hosts, h)
		if id, ok := idOpt.Get(); ok {
			spec.Identities = append(spec.Identities, id)
		}
		spec.Nodes = append(spec.Nodes, n)
		if preferProf {
			spec.PreferProfileIdentityNodes = append(spec.PreferProfileIdentityNodes, n.ID())
		}
		if secOpt != nil {
			secrets = append(secrets, *secOpt)
		}
	}
	bundle, bErr := inventory.NewImportBundle(spec)
	if bErr != nil {
		return payload, bErr
	}
	return ports.PasswordEnrollmentPayload{Bundle: bundle, Secrets: secrets}, nil
}

func appendTableMetaWarnings(spec *inventory.ImportBundleSpec, in tableBundleInput) {
	if in.transcoded && in.encoding != "" {
		appendLocalizedImportWarning(spec, "table_transcoded_encoding", in.format,
			i18n.NewMessage(i18n.KeyHostStoreImportWarnTranscoded, i18n.BoundStr("encoding", in.encoding)))
	}
	if in.cols.SkippedPreambleRows > 0 {
		appendLocalizedImportWarning(spec, "table_skipped_preamble_rows", in.format,
			i18n.NewMessage(i18n.KeyHostStoreImportWarnPreamble, i18n.Int("count", in.cols.SkippedPreambleRows)))
	}
	if len(in.cols.IgnoredColumns) > 0 {
		appendLocalizedImportWarning(spec, "table_ignored_columns", in.format,
			i18n.NewMessage(i18n.KeyHostStoreImportWarnIgnoredCols, i18n.BoundStr("columns", strings.Join(in.cols.IgnoredColumns, ", "))))
	}
	if len(in.otherSheets) > 0 {
		appendLocalizedImportWarning(spec, "table_xlsx_multiple_sheets", in.selectedSheet,
			i18n.NewMessage(
				i18n.KeyHostStoreImportWarnMultiSheet,
				i18n.BoundStr("selected", in.selectedSheet),
				i18n.BoundStr("others", strings.Join(in.otherSheets, ", ")),
			))
	}
}

func validateTableRowWidth(format string, cols tablecodec.ColumnMap, rec []string, rowNo int) error {
	want := 4
	if cols.HasHeader {
		want = cols.HeaderLen
	}
	if format == xlsxFormatName && cols.HasHeader {
		if len(rec) <= want {
			return nil
		}
	} else if len(rec) == want {
		return nil
	}
	return domi18n.WrapSentinel(
		ports.ErrCorruptData,
		i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVColumnCountMismatch, i18n.Int("row", rowNo), i18n.Int("got", len(rec)), i18n.Int("want", want)),
	)
}

func preallocateTableNodeIDs(cols tablecodec.ColumnMap, rows [][]string) map[string]bool {
	used := make(map[string]bool, len(rows))
	if cols.Name < 0 {
		return used
	}
	for _, rec := range rows {
		raw := tablecodec.Cell(rec, cols.Name)
		if nid, err := inventory.ParseNodeID(raw); err == nil {
			used[nid.String()] = true
		}
	}
	return used
}

func decodeTableRow(
	spec *inventory.ImportBundleSpec,
	in tableBundleInput,
	rec []string,
	rowNo int,
	usedIDs map[string]bool,
	pwSeq *int,
) (h inventory.Host, idOpt algebraic.Option[inventory.Identity], n inventory.Node, preferProf bool, enrollSec *ports.PasswordEnrollSecret, err error) {
	rawHost := tablecodec.Cell(rec, in.cols.Host)
	ep, err := parseTableEndpoint(rawHost, tablecodec.Cell(rec, in.cols.Port), in.defaultPort)
	if err != nil {
		return h, idOpt, n, false, nil, rowFieldErr(rowNo, "endpoint", err)
	}
	nid, err := resolveTableNodeID(spec, in.cols, rec, rawHost, ep, rowNo, usedIDs)
	if err != nil {
		return h, idOpt, n, false, nil, err
	}
	profiles, err := parseTableRowProfiles(tablecodec.Cell(rec, in.cols.Profiles), in.tabOpts)
	if err != nil {
		return h, idOpt, n, false, nil, rowFieldErr(rowNo, "profiles", err)
	}
	syncSrc, err := buildOptionalSyncSource(in.format, in.syncKey, nid.String(), in.originFile)
	if err != nil {
		return h, idOpt, n, false, nil, err
	}
	h, err = buildImportedHost(nid, ep, syncSrc)
	if err != nil {
		return h, idOpt, n, false, nil, err
	}
	dec, err := resolveTableRowIdentity(nid, in.cols, rec, in.tabOpts, profiles, syncSrc, rowNo, in.allowPasswordEnroll, pwSeq)
	if err != nil {
		return h, idOpt, n, false, nil, err
	}
	n, err = buildTableNode(nid, h.ID(), dec.identRef, profiles, in.cols, rec, rowNo, syncSrc)
	if err != nil && dec.enrollSecret != nil {
		dec.enrollSecret.Clear()
		dec.enrollSecret = nil
	}
	return h, dec.ident, n, dec.preferProfile, dec.enrollSecret, err
}

func rowFieldErr(rowNo int, field string, err error) error {
	return i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", field))
}

func resolveTableNodeID(
	spec *inventory.ImportBundleSpec,
	cols tablecodec.ColumnMap,
	rec []string,
	rawHost string,
	ep netaddr.Endpoint,
	rowNo int,
	usedIDs map[string]bool,
) (inventory.NodeID, error) {
	rawName := tablecodec.Cell(rec, cols.Name)
	if rawName != "" || !cols.HasHeader {
		nid, err := inventory.ParseNodeID(rawName)
		if err != nil {
			return algebraic.Zero[inventory.NodeID](), rowFieldErr(rowNo, "alias", err)
		}
		return nid, nil
	}
	nid, err := deriveTableNodeID(ep.Host(), usedIDs)
	if err != nil {
		return algebraic.Zero[inventory.NodeID](), rowFieldErr(rowNo, "alias", err)
	}
	appendLocalizedImportWarning(spec, "table_derived_node_id", rawHost, i18n.NewMessage(
		i18n.KeyHostStoreImportWarnDerivedID,
		i18n.BoundStr("host", rawHost),
		i18n.BoundStr("node", nid.String()),
	))
	return nid, nil
}

func deriveTableNodeID(host netaddr.CanonicalHost, usedIDs map[string]bool) (inventory.NodeID, error) {
	hostStr := host.String()
	var cand string
	if host.IsIP() || inventory.IsBareIPLiteral(hostStr) {
		sum := sha256.Sum256([]byte(hostStr))
		cand = allocateHashedNodeID("ssh-"+hex.EncodeToString(sum[:4]), usedIDs)
	} else if parsed, err := inventory.ParseNodeID(hostStr); err == nil {
		cand = inventory.AllocateBoundedDerivedID("", parsed.String(), func(c string) bool { return usedIDs[c] })
	} else {
		sum := sha256.Sum256([]byte(hostStr))
		cand = allocateHashedNodeID("ssh-"+hex.EncodeToString(sum[:4]), usedIDs)
	}
	nid, err := inventory.ParseNodeID(cand)
	if err != nil {
		return algebraic.Zero[inventory.NodeID](), err
	}
	usedIDs[nid.String()] = true
	return nid, nil
}

func allocateHashedNodeID(base string, usedIDs map[string]bool) string {
	cand := base
	for seq := 2; usedIDs[cand]; seq++ {
		cand = base + "-" + strconv.Itoa(seq)
	}
	return cand
}

func buildImportedHost(nid inventory.NodeID, ep netaddr.Endpoint, syncSrc algebraic.Option[inventory.SyncSource]) (inventory.Host, error) {
	hid, err := inventory.ParseHostID(inventory.FormatBoundedDerivedID("host-", nid.String()))
	if err != nil {
		return algebraic.Zero[inventory.Host](), err
	}
	return inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: syncSrc})
}

func buildImportedIdentity(
	nid inventory.NodeID,
	user option.Username,
	auth inventory.AuthMethod,
	syncSrc algebraic.Option[inventory.SyncSource],
) (inventory.Identity, error) {
	iid, err := inventory.ParseIdentityID(inventory.FormatBoundedDerivedID("ident-", nid.String()))
	if err != nil {
		return algebraic.Zero[inventory.Identity](), err
	}
	return inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth, SyncSource: syncSrc})
}

func parseTableRowProfiles(raw string, tabOpts ports.TabularImportOptions) ([]inventory.ProfileID, error) {
	parts := splitTableTagList(raw)
	if len(parts) == 0 {
		return tabOpts.DefaultProfiles(), nil
	}
	if len(parts) > maxTableRowProfiles {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreTableTooManyProfiles, i18n.Int("max", maxTableRowProfiles))
	}
	out := make([]inventory.ProfileID, 0, len(parts))
	seen := make(map[inventory.ProfileID]bool, len(parts))
	for _, p := range parts {
		pid, err := inventory.ParseProfileID(p)
		if err != nil {
			return nil, err
		}
		if seen[pid] {
			return nil, tableAuthConflictErr("duplicate_profile")
		}
		seen[pid] = true
		out = append(out, pid)
	}
	return out, nil
}

func resolveTableRowIdentity(
	nid inventory.NodeID,
	cols tablecodec.ColumnMap,
	rec []string,
	tabOpts ports.TabularImportOptions,
	profiles []inventory.ProfileID,
	syncSrc algebraic.Option[inventory.SyncSource],
	rowNo int,
	allowPasswordEnroll bool,
	pwSeq *int,
) (tableRowIdentityDecision, error) {
	rawUser := tablecodec.Cell(rec, cols.User)
	rawIdent := tablecodec.Cell(rec, cols.Identity)
	rawKey := tablecodec.Cell(rec, cols.KeyPath)
	rawCert := tablecodec.Cell(rec, cols.CertPath)
	rawPWRef := tablecodec.Cell(rec, cols.PasswordRef)
	rawAuthRaw := tablecodec.Cell(rec, cols.AuthKind)
	rawPW := ""
	if allowPasswordEnroll && cols.Password >= 0 {
		cand := tablecodec.RawCell(rec, cols.Password)
		if strings.TrimSpace(cand) != "" {
			rawPW = cand
		}
	}

	authKind, err := normalizeTableAuthKind(rawAuthRaw)
	if err != nil {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth_kind", err)
	}
	if rawPW != "" {
		userOpt, uErr := resolveTableRowUser(rawUser, tabOpts, rowNo)
		if uErr != nil {
			return tableRowIdentityDecision{}, uErr
		}
		return buildEnrollPasswordRowIdentity(nid, userOpt, authKind, rawIdent, rawKey, rawCert, rawPWRef, rawPW, syncSrc, rowNo, pwSeq)
	}
	hasExplicitCred := rawKey != "" || rawCert != "" || rawPWRef != "" || authKind != ""
	if rawIdent != "" && hasExplicitCred {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", tableAuthConflictErr("identity+explicit_auth"))
	}
	userOpt, err := resolveTableRowUser(rawUser, tabOpts, rowNo)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	if hasExplicitCred {
		return buildExplicitRowIdentity(nid, userOpt, authKind, rawKey, rawCert, rawPWRef, syncSrc, rowNo)
	}
	effIdent, err := resolveEffectiveRowIdentID(rawIdent, tabOpts, rowNo)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	if rid, ok := effIdent.Get(); ok {
		return tableRowIdentityDecision{identRef: algebraic.Some(rid)}, nil
	}
	return buildDefaultOrProfileRowIdentity(nid, userOpt, profiles, tabOpts.DefaultAuthKind(), syncSrc, rowNo)
}

func buildEnrollPasswordRowIdentity(
	nid inventory.NodeID,
	userOpt algebraic.Option[option.Username],
	authKind, rawIdent, rawKey, rawCert, rawPWRef, rawPW string,
	syncSrc algebraic.Option[inventory.SyncSource],
	rowNo int,
	pwSeq *int,
) (tableRowIdentityDecision, error) {
	if rawIdent != "" {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", tableAuthConflictErr("identity+password"))
	}
	if rawPWRef != "" {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", tableAuthConflictErr("password+password_ref"))
	}
	if rawKey != "" || rawCert != "" {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", tableAuthConflictErr("password+key_path"))
	}
	if authKind != "" && authKind != "password" {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", tableAuthConflictErr("password+auth_kind"))
	}
	user, ok := userOpt.Get()
	if !ok {
		_, err := option.ParseUsername("")
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "user", err)
	}
	*pwSeq++
	placeholder, err := secret.NewRef(enrollPlaceholderStore, enrollPlaceholderItemPref+strconv.Itoa(*pwSeq))
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	auth, err := inventory.NewAuthPassword(placeholder)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	id, err := buildImportedIdentity(nid, user, auth, syncSrc)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	sec := &ports.PasswordEnrollSecret{
		IdentityID:     id.ID(),
		PlaceholderRef: placeholder,
		Raw:            []byte(rawPW),
	}
	return tableRowIdentityDecision{
		identRef:     algebraic.Some(id.ID()),
		ident:        algebraic.Some(id),
		enrollSecret: sec,
	}, nil
}

func resolveTableRowUser(rawUser string, tabOpts ports.TabularImportOptions, rowNo int) (algebraic.Option[option.Username], error) {
	if rawUser == "" {
		return tabOpts.DefaultUser(), nil
	}
	u, err := option.ParseUsername(rawUser)
	if err != nil {
		return algebraic.None[option.Username](), rowFieldErr(rowNo, "user", err)
	}
	return algebraic.Some(u), nil
}

func resolveEffectiveRowIdentID(rawIdent string, tabOpts ports.TabularImportOptions, rowNo int) (algebraic.Option[inventory.IdentityID], error) {
	if rawIdent == "" {
		return tabOpts.DefaultIdentity(), nil
	}
	id, err := inventory.ParseIdentityID(rawIdent)
	if err != nil {
		return algebraic.None[inventory.IdentityID](), rowFieldErr(rowNo, "identity", err)
	}
	return algebraic.Some(id), nil
}

func buildExplicitRowIdentity(
	nid inventory.NodeID,
	userOpt algebraic.Option[option.Username],
	authKind, rawKey, rawCert, rawPWRef string,
	syncSrc algebraic.Option[inventory.SyncSource],
	rowNo int,
) (tableRowIdentityDecision, error) {
	user, ok := userOpt.Get()
	if !ok {
		_, err := option.ParseUsername("")
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "user", err)
	}
	auth, err := resolveExplicitRowAuth(authKind, rawKey, rawCert, rawPWRef)
	if err != nil {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", err)
	}
	id, err := buildImportedIdentity(nid, user, auth, syncSrc)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	return tableRowIdentityDecision{identRef: algebraic.Some(id.ID()), ident: algebraic.Some(id)}, nil
}

func buildDefaultOrProfileRowIdentity(
	nid inventory.NodeID,
	userOpt algebraic.Option[option.Username],
	profiles []inventory.ProfileID,
	defaultAuthKind string,
	syncSrc algebraic.Option[inventory.SyncSource],
	rowNo int,
) (tableRowIdentityDecision, error) {
	user, ok := userOpt.Get()
	if !ok {
		return tableRowIdentityDecision{}, nil
	}
	auth, err := buildEffectiveDefaultAuth(defaultAuthKind)
	if err != nil {
		return tableRowIdentityDecision{}, rowFieldErr(rowNo, "auth", err)
	}
	id, err := buildImportedIdentity(nid, user, auth, syncSrc)
	if err != nil {
		return tableRowIdentityDecision{}, err
	}
	return tableRowIdentityDecision{
		identRef:      algebraic.Some(id.ID()),
		ident:         algebraic.Some(id),
		preferProfile: len(profiles) > 0,
	}, nil
}

func normalizeTableAuthKind(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", "agent", "password_prompt", "private_key", "password":
		return norm, nil
	case "prompt":
		return "password_prompt", nil
	case "key":
		return "private_key", nil
	default:
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreTableInvalidAuthKind, i18n.BoundStr("value", raw))
	}
}

func tableAuthConflictErr(reason string) error {
	return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreTableAuthConflict, i18n.BoundStr("reason", reason))
}

func resolveExplicitRowAuth(authKind, rawKey, rawCert, rawPWRef string) (inventory.AuthMethod, error) {
	if rawPWRef != "" {
		if rawKey != "" || rawCert != "" {
			return nil, tableAuthConflictErr("password_ref+key_path")
		}
		if authKind != "" && authKind != "password" {
			return nil, tableAuthConflictErr("password_ref+auth_kind")
		}
		ref, err := secret.ParseRef(rawPWRef)
		if err != nil {
			return nil, err
		}
		return inventory.NewAuthPassword(ref)
	}
	switch authKind {
	case "password":
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreTablePasswordNeedsRef)
	case "agent":
		if rawKey != "" || rawCert != "" {
			return nil, tableAuthConflictErr("agent+key_path")
		}
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	case "password_prompt":
		if rawKey != "" || rawCert != "" {
			return nil, tableAuthConflictErr("password_prompt+key_path")
		}
		return inventory.NewAuthPasswordPrompt(), nil
	case "private_key":
		if rawKey == "" {
			return nil, tableAuthConflictErr("private_key_requires_key_path")
		}
		return parseTableAuth(rawKey, rawCert)
	default:
		return parseTableAuth(rawKey, rawCert)
	}
}

func buildEffectiveDefaultAuth(defaultAuthKind string) (inventory.AuthMethod, error) {
	switch defaultAuthKind {
	case "", "agent":
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	case "password_prompt":
		return inventory.NewAuthPasswordPrompt(), nil
	case "private_key":
		return nil, tableAuthConflictErr("default_private_key_requires_key_path")
	default:
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreTableInvalidAuthKind, i18n.BoundStr("value", defaultAuthKind))
	}
}

func buildTableNode(
	nid inventory.NodeID,
	hostID inventory.HostID,
	identRef algebraic.Option[inventory.IdentityID],
	profiles []inventory.ProfileID,
	cols tablecodec.ColumnMap,
	rec []string,
	rowNo int,
	syncSrc algebraic.Option[inventory.SyncSource],
) (inventory.Node, error) {
	proxy, err := parseTableProxy(tablecodec.Cell(rec, cols.ProxyJump))
	if err != nil {
		return algebraic.Zero[inventory.Node](), rowFieldErr(rowNo, "proxy_jump", err)
	}
	aliases, err := mapSliceErr(splitTableSemiList(tablecodec.Cell(rec, cols.Aliases)), inventory.ParseAlias)
	if err != nil {
		return algebraic.Zero[inventory.Node](), rowFieldErr(rowNo, "aliases", err)
	}
	tags, err := mapSliceErr(splitTableTagList(tablecodec.Cell(rec, cols.Tags)), inventory.ParseTag)
	if err != nil {
		return algebraic.Zero[inventory.Node](), rowFieldErr(rowNo, "tags", err)
	}
	return inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hostID, IdentityRef: identRef, Profiles: profiles,
		Aliases: aliases, Tags: tags, Proxy: proxy,
		Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
		SyncSource: syncSrc, Description: tablecodec.Cell(rec, cols.Description),
	})
}

func parseTableEndpoint(rawHost, rawPort string, defPort uint16) (netaddr.Endpoint, error) {
	if rawPort == "" && (strings.Contains(rawHost, "]:") || strings.Count(rawHost, ":") == 1) {
		hp, err := netaddr.ParseHostPort(rawHost)
		if err != nil {
			return algebraic.Zero[netaddr.Endpoint](), err
		}
		return netaddr.NewEndpoint(hp.Host(), hp.Port())
	}
	ch, err := netaddr.ParseCanonicalHost(rawHost)
	if err != nil {
		return algebraic.Zero[netaddr.Endpoint](), err
	}
	port := defPort
	if rawPort != "" {
		port, err = parseTablePort(rawPort)
		if err != nil {
			return algebraic.Zero[netaddr.Endpoint](), err
		}
	}
	return netaddr.NewEndpoint(ch, port)
}

func parseTablePort(rawPort string) (uint16, error) {
	intPart := rawPort
	if idx := strings.IndexByte(rawPort, '.'); idx >= 0 {
		frac := rawPort[idx+1:]
		if frac == "" || strings.Trim(frac, "0") != "" {
			return 0, i18n.E(i18n.KeyHostStoreCSVInvalidPort, i18n.BoundStr("port", rawPort))
		}
		intPart = rawPort[:idx]
	}
	v, err := strconv.ParseUint(intPart, 10, 16)
	if err != nil || v == 0 {
		return 0, i18n.E(i18n.KeyHostStoreCSVInvalidPort, i18n.BoundStr("port", rawPort))
	}
	return uint16(v), nil
}

func parseTableAuth(rawKeys, rawCerts string) (inventory.AuthMethod, error) {
	keyStrs, certStrs := splitTableSemiList(rawKeys), splitTableSemiList(rawCerts)
	if len(keyStrs) == 0 {
		if len(certStrs) > 0 {
			return nil, i18n.E(i18n.KeyHostStoreCSVCertRequiresKey)
		}
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	}
	keys, err := mapSliceErr(keyStrs, inventory.ParseKeyPathSpec)
	if err != nil {
		return nil, err
	}
	ne, err := algebraic.NonEmptyFromSlice(keys)
	if err != nil {
		return nil, err
	}
	certs, err := mapSliceErr(certStrs, inventory.ParseCertPathSpec)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(ne, algebraic.None[inventory.KeyPassphraseBinding](), certs)
}

func parseTableProxy(raw string) (option.ProxyRoute, error) {
	if raw == "" {
		return option.NewProxyUnset(), nil
	}
	return option.ParseProxyJump(raw)
}

func splitTableSemiList(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ";") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitTableTagList(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for part := range strings.FieldsFuncSeq(raw, func(r rune) bool { return r == ';' || r == ',' }) {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}
