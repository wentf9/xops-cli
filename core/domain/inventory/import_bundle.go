package inventory

import (
	"cmp"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type ImportBundleSpec struct {
	SourceFormat               string
	Hosts                      []Host
	Identities                 []Identity
	Nodes                      []Node
	Warnings                   []ImportWarning
	PreferProfileIdentityNodes []NodeID
}

//xops:opaque
//xops:failclosed
type ImportBundle struct {
	sourceFormat               string
	hosts                      []Host
	identities                 []Identity
	nodes                      []Node
	warnings                   []ImportWarning
	preferProfileIdentityNodes []NodeID
	valid                      bool
}

func NewImportBundle(spec ImportBundleSpec) (ImportBundle, error) {
	fmtName, err := validateSourceFormat(spec.SourceFormat, ErrInvalidID, ErrInvalidImportBundle)
	if err != nil {
		return ImportBundle{}, err
	}
	hosts, _, _, err := validateUniqueHosts(spec.Hosts)
	if err != nil {
		return ImportBundle{}, domi18n.WrapSentinel(ErrInvalidImportBundle, err)
	}
	idents, _, err := indexUnique(spec.Identities, Identity.IsValid, Identity.ID, IdentityID.Compare, ErrInvalidIdentity)
	if err != nil {
		return ImportBundle{}, domi18n.WrapSentinel(ErrInvalidImportBundle, err)
	}
	nodes, err := validateBundleNodes(spec.Nodes)
	if err != nil {
		return ImportBundle{}, domi18n.WrapSentinel(ErrInvalidImportBundle, err)
	}
	warnings, err := cloneAndSortWarnings(spec.Warnings)
	if err != nil {
		return ImportBundle{}, err
	}
	preferProf, err := cloneAndSortNodeIDs(spec.PreferProfileIdentityNodes)
	if err != nil {
		return ImportBundle{}, err
	}
	return ImportBundle{fmtName, hosts, idents, nodes, warnings, preferProf, true}, nil
}

func cloneAndSortNodeIDs(raw []NodeID) ([]NodeID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]NodeID, len(raw))
	for i, id := range raw {
		if !id.IsValid() {
			return nil, domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "prefer_profile_identity_nodes"), domi18n.Int("index", i))
		}
		out[i] = id
	}
	slices.SortFunc(out, NodeID.Compare)
	return slices.Compact(out), nil
}

func validateBundleNodes(raw []Node) ([]Node, error) {
	out, _, _, err := indexUniqueWithAliases(
		raw, Node.IsValid, Node.ID, NodeID.String, NodeID.Compare,
		func(n Node) []string { return aliasStrings(n.aliases) },
		"alias", ErrInvalidNode, ErrDuplicateAssetID,
	)
	return out, err
}

func cloneAndSortWarnings(raw []ImportWarning) ([]ImportWarning, error) {
	return cloneAndSortValid(raw, ImportWarning.IsValid, func(a, b ImportWarning) int {
		return cmp.Or(cmp.Compare(a.Code(), b.Code()), cmp.Compare(a.Subject(), b.Subject()), cmp.Compare(a.Message(), b.Message()))
	}, "warnings", ErrInvalidImportBundle)
}

func (b ImportBundle) IsValid() bool             { return b.valid && b.sourceFormat != "" }
func (b ImportBundle) IsZero() bool              { return !b.IsValid() }
func (b ImportBundle) SourceFormat() string      { return b.sourceFormat }
func (b ImportBundle) Hosts() []Host             { return slices.Clone(b.hosts) }
func (b ImportBundle) Identities() []Identity    { return slices.Clone(b.identities) }
func (b ImportBundle) Nodes() []Node             { return slices.Clone(b.nodes) }
func (b ImportBundle) Warnings() []ImportWarning { return slices.Clone(b.warnings) }
func (b ImportBundle) PreferProfileIdentityNodes() []NodeID {
	return slices.Clone(b.preferProfileIdentityNodes)
}
func (b ImportBundle) Equal(o ImportBundle) bool {
	return b.IsValid() && o.IsValid() && b.sourceFormat == o.sourceFormat &&
		slices.EqualFunc(b.hosts, o.hosts, Host.Equal) && slices.EqualFunc(b.identities, o.identities, Identity.Equal) &&
		slices.EqualFunc(b.nodes, o.nodes, Node.Equal) && slices.EqualFunc(b.warnings, o.warnings, ImportWarning.Equal) &&
		slices.EqualFunc(b.preferProfileIdentityNodes, o.preferProfileIdentityNodes, NodeID.Equal)
}

func PlanImport(existing Graph, bundle ImportBundle) (ImportReport, error) {
	return PlanImportWithOptions(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncAddOnly})
}

func checkImportSecretStores(knownStores []string, bundle ImportBundle, report *ImportReport) {
	if len(knownStores) == 0 {
		return
	}
	refs, badOwner, ok := collectEntitySecretRefs(bundle.identities, nil, bundle.nodes)
	if !ok {
		appendImportEntry(report, ImportEntry{AssetKind: "secret_store", AssetID: badOwner, Action: ImportActionConflict, Reason: "invalid_auth_method"})
		return
	}
	for _, sr := range refs {
		if !slices.Contains(knownStores, sr.Ref.Store()) {
			appendImportEntry(report, ImportEntry{AssetKind: "secret_store", AssetID: sr.OwnerID, Action: ImportActionConflict, Reason: "unknown_secret_store:" + sr.Ref.Store()})
		}
	}
}

func appendImportEntry(report *ImportReport, e ImportEntry) {
	report.Entries = append(report.Entries, e)
	switch e.Action {
	case ImportActionAdd:
		report.AddCount++
	case ImportActionUpdate:
		report.UpdateCount++
	case ImportActionPrune:
		report.PruneCount++
	case ImportActionUnchanged:
		report.UnchangedCount++
	case ImportActionConflict:
		report.ConflictCount++
	}
}
