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
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type tableBundleInput struct {
	format      string
	cols        tablecodec.ColumnMap
	rows        [][]string
	encoding    string
	transcoded  bool
	defaultPort uint16
	syncKey     string
	originFile  string
}

func mapTableCodecErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, tablecodec.ErrPlaintextSecretForbidden):
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, domi18n.WrapSentinel(ErrPlaintextSecretForbidden, err))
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
	spec := inventory.ImportBundleSpec{
		SourceFormat: in.format,
		Hosts:        make([]inventory.Host, 0, len(in.rows)),
		Identities:   make([]inventory.Identity, 0, len(in.rows)),
		Nodes:        make([]inventory.Node, 0, len(in.rows)),
	}
	appendTableMetaWarnings(&spec, in)
	usedIDs := preallocateTableNodeIDs(in.cols, in.rows)
	for rowIdx, rec := range in.rows {
		if err := validateTableRowWidth(in.cols, rec, rowIdx+1); err != nil {
			return algebraic.Zero[inventory.ImportBundle](), err
		}
		h, id, n, err := decodeTableRow(&spec, in, rec, rowIdx+1, usedIDs)
		if err != nil {
			return algebraic.Zero[inventory.ImportBundle](), err
		}
		spec.Hosts = append(spec.Hosts, h)
		spec.Identities = append(spec.Identities, id)
		spec.Nodes = append(spec.Nodes, n)
	}
	return inventory.NewImportBundle(spec)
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
}

func validateTableRowWidth(cols tablecodec.ColumnMap, rec []string, rowNo int) error {
	want := 4
	if cols.HasHeader {
		want = cols.HeaderLen
	}
	if len(rec) != want {
		return domi18n.WrapSentinel(
			ports.ErrCorruptData,
			i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVColumnCountMismatch, i18n.Int("row", rowNo), i18n.Int("got", len(rec)), i18n.Int("want", want)),
		)
	}
	return nil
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
) (h inventory.Host, id inventory.Identity, n inventory.Node, err error) {
	rawHost := tablecodec.Cell(rec, in.cols.Host)
	ep, err := parseTableEndpoint(rawHost, tablecodec.Cell(rec, in.cols.Port), in.defaultPort)
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "endpoint"))
	}
	nid, err := resolveTableNodeID(spec, in.cols, rec, rawHost, ep, rowNo, usedIDs)
	if err != nil {
		return h, id, n, err
	}
	user, err := option.ParseUsername(tablecodec.Cell(rec, in.cols.User))
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "user"))
	}
	auth, err := parseTableAuth(tablecodec.Cell(rec, in.cols.KeyPath), tablecodec.Cell(rec, in.cols.CertPath))
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "auth"))
	}
	return buildTableEntities(in.format, nid, ep, user, auth, in.cols, rec, rowNo, in.syncKey, in.originFile)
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
			return algebraic.Zero[inventory.NodeID](), i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "alias"))
		}
		return nid, nil
	}
	nid, err := deriveTableNodeID(ep.Host(), usedIDs)
	if err != nil {
		return algebraic.Zero[inventory.NodeID](), i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "alias"))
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

func buildTableEntities(
	format string,
	nid inventory.NodeID, ep netaddr.Endpoint, user option.Username, auth inventory.AuthMethod,
	cols tablecodec.ColumnMap, rec []string, rowNo int, syncKey, originFile string,
) (h inventory.Host, id inventory.Identity, n inventory.Node, err error) {
	syncSrc, err := buildOptionalSyncSource(format, syncKey, nid.String(), originFile)
	if err != nil {
		return h, id, n, err
	}
	h, id, err = buildImportedHostIdentity(nid, ep, user, auth, syncSrc)
	if err != nil {
		return h, id, n, err
	}
	proxy, err := parseTableProxy(tablecodec.Cell(rec, cols.ProxyJump))
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "proxy_jump"))
	}
	aliases, err := mapSliceErr(splitTableSemiList(tablecodec.Cell(rec, cols.Aliases)), inventory.ParseAlias)
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "aliases"))
	}
	tags, err := mapSliceErr(splitTableTagList(tablecodec.Cell(rec, cols.Tags)), inventory.ParseTag)
	if err != nil {
		return h, id, n, i18n.WrapS(ErrInvalidCSV, err, i18n.KeyHostStoreCSVRowInvalidField, i18n.Int("row", rowNo), i18n.Str("field", "tags"))
	}
	n, err = inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: h.ID(), IdentityRef: algebraic.Some(id.ID()), Aliases: aliases, Tags: tags,
		Proxy: proxy, Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
		SyncSource: syncSrc, Description: tablecodec.Cell(rec, cols.Description),
	})
	return h, id, n, err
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
