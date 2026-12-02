package inventory

import (
	"cmp"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

// ImportBundleSpec 是构造格式无关 ImportBundle 的入参规格（ADR-006 100% 零 v1 代码）。
type ImportBundleSpec struct {
	SourceFormat string
	Hosts        []Host
	Identities   []Identity
	Nodes        []Node
	Warnings     []ImportWarning
}

// ImportBundle 是面向 FormatImporter 的格式无关资产导入容器（如 openssh/csv）；
// 构造期强制去重排序并校验包内 ID/别名唯一性，零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ImportBundle struct {
	sourceFormat string
	hosts        []Host
	identities   []Identity
	nodes        []Node
	warnings     []ImportWarning
	valid        bool
}

// NewImportBundle 校验格式标识、资产集合唯一性与告警并构造不可变 ImportBundle。
func NewImportBundle(spec ImportBundleSpec) (ImportBundle, error) {
	fmtName, err := invgraph.ValidateSourceFormat(spec.SourceFormat, ErrInvalidID, ErrInvalidImportBundle)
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
	return ImportBundle{fmtName, hosts, idents, nodes, warnings, true}, nil
}

func validateBundleNodes(raw []Node) ([]Node, error) {
	out, _, _, err := invgraph.IndexUniqueWithAliases(
		raw, Node.IsValid, Node.ID, NodeID.String, NodeID.Compare,
		func(n Node) []string { return aliasStrings(n.aliases) },
		"alias", ErrInvalidNode, ErrDuplicateAssetID,
	)
	return out, err
}

func cloneAndSortWarnings(raw []ImportWarning) ([]ImportWarning, error) {
	return invgraph.CloneAndSortValid(raw, ImportWarning.IsValid, func(a, b ImportWarning) int {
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
func (b ImportBundle) Equal(o ImportBundle) bool {
	return b.IsValid() && o.IsValid() && b.sourceFormat == o.sourceFormat &&
		slices.EqualFunc(b.hosts, o.hosts, Host.Equal) && slices.EqualFunc(b.identities, o.identities, Identity.Equal) &&
		slices.EqualFunc(b.nodes, o.nodes, Node.Equal) && slices.EqualFunc(b.warnings, o.warnings, ImportWarning.Equal)
}

// PlanImport 对现有资产图 existing 与导入包 bundle 执行纯函数确定性冲突与合并预检：
// 逐项分类 Host（含 Host.Aliases 跨条目冲突）/Identity/Node，校验跨集合引用、别名碰撞、合并 ProxyJump DAG 与 KnownStores。
func PlanImport(existing Graph, bundle ImportBundle) (ImportReport, error) {
	if !existing.IsValid() {
		return ImportReport{}, ErrInvalidGraph
	}
	if !bundle.IsValid() {
		return ImportReport{}, ErrInvalidImportBundle
	}
	report := ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()}
	emit := func(d invgraph.ImportEntryData) {
		appendImportEntry(&report, ImportEntry{AssetKind: d.AssetKind, AssetID: d.AssetID, Action: mapImportAction(d.Action), Reason: d.Reason})
	}
	availHosts := invgraph.ClassifyHostImport(
		existing.hosts, bundle.hosts, Host.ID, HostID.String,
		func(h Host) []string { return aliasStrings(h.aliases) },
		Host.Equal, emit,
	)
	availIdents := invgraph.ClassifyAssetSlice("identity", existing.identities, bundle.identities, Identity.ID, IdentityID.String, Identity.Equal, emit)
	mergedNodes := invgraph.ClassifyNodeImport(
		existing.nodes, bundle.nodes, Node.ID, NodeID.String,
		func(n Node) []string { return aliasStrings(n.aliases) },
		func(n Node) bool { return availHosts[n.hostRef] && availIdents[n.identityRef] },
		Node.Equal, emit,
	)
	if _, err := ValidateProxyDAG(mergedNodes, existing.openSSHNodes, DefaultMaxJumpDepth); err != nil {
		appendImportEntry(&report, ImportEntry{AssetKind: "graph", AssetID: "proxy_dag", Action: ImportActionConflict, Reason: err.Error()})
	}
	checkImportSecretStores(existing.knownStores, bundle, &report)
	return report, nil
}

func checkImportSecretStores(knownStores []string, bundle ImportBundle, report *ImportReport) {
	if len(knownStores) == 0 {
		return
	}
	refs, badOwner, ok := collectEntitySecretRefs(bundle.identities, bundle.nodes)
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

func mapImportAction(code uint8) ImportActionKind {
	switch code {
	case invgraph.ActionAdd:
		return ImportActionAdd
	case invgraph.ActionUnchanged:
		return ImportActionUnchanged
	case invgraph.ActionConflict:
		return ImportActionConflict
	default:
		return ImportActionInvalid
	}
}

func appendImportEntry(report *ImportReport, e ImportEntry) {
	report.Entries = append(report.Entries, e)
	switch e.Action {
	case ImportActionAdd:
		report.AddCount++
	case ImportActionUnchanged:
		report.UnchangedCount++
	case ImportActionConflict:
		report.ConflictCount++
	}
}
