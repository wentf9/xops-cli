package inventory

import (
	"cmp"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

// ImportWarning 描述格式导入过程中产生的非致命诊断告警（已校验单行纯文本）；
// 可选携带延迟渲染的结构化本地化消息（仅内存使用，不参与 JSON 线协议编解码与规范相等性比对）。
//
//xops:opaque
//xops:failclosed
type ImportWarning struct {
	code, subject, message string
	localized              algebraic.Option[domi18n.Message]
	valid                  bool
}

// NewImportWarning 校验告警码、主题与消息并构造不可变 ImportWarning。
func NewImportWarning(code, subject, message string) (ImportWarning, error) {
	subj, msg, err := invgraph.ValidateImportWarningRaw(code, subject, message, ErrInvalidID, ErrInvalidImportBundle)
	if err != nil {
		return ImportWarning{}, err
	}
	return ImportWarning{code: code, subject: subj, message: msg, valid: true}, nil
}

// NewLocalizedImportWarning 校验告警码、主题与结构化本地化消息并构造不可变 ImportWarning，
// 自动以 msg.Canonical() 填充规范英文 message 字段，并保留 msg 供人类可读终端按语种渲染。
func NewLocalizedImportWarning(code, subject string, msg domi18n.Message) (ImportWarning, error) {
	if !msg.IsValid() {
		return ImportWarning{}, domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "message"))
	}
	w, err := NewImportWarning(code, subject, msg.Canonical())
	if err != nil {
		return ImportWarning{}, err
	}
	w.localized = algebraic.Some(msg)
	return w, nil
}
func (w ImportWarning) IsValid() bool   { return w.valid && w.code != "" && w.message != "" }
func (w ImportWarning) Code() string    { return w.code }
func (w ImportWarning) Subject() string { return w.subject }
func (w ImportWarning) Message() string { return w.message }

// LocalizedMessage 返回告警可选的延迟本地化结构化消息；零值、无效或经 JSON 反序列化后的告警返回 None。
func (w ImportWarning) LocalizedMessage() algebraic.Option[domi18n.Message] {
	if !w.IsValid() {
		return algebraic.None[domi18n.Message]()
	}
	return w.localized
}
func (w ImportWarning) Equal(o ImportWarning) bool {
	return w.IsValid() && o.IsValid() && w.code == o.code && w.subject == o.subject && w.message == o.message
}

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
	hosts, _, err := validateUniqueHosts(spec.Hosts)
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
	out, _, err := invgraph.IndexUniqueWithAliases(
		raw, Node.IsValid, Node.ID, NodeID.String, NodeID.Compare,
		func(n Node) []string { return aliasStrings(n.aliases) },
		"alias", ErrInvalidNode, ErrDuplicateAssetID,
	)
	return out, err
}

func cloneAndSortWarnings(raw []ImportWarning) ([]ImportWarning, error) {
	return invgraph.CloneAndSortValid(raw, ImportWarning.IsValid, func(a, b ImportWarning) int {
		return cmp.Or(cmp.Compare(a.code, b.code), cmp.Compare(a.subject, b.subject), cmp.Compare(a.message, b.message))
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

// ImportActionKind 标识导入预检对单条资产的分类决策；零值 ImportActionInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type ImportActionKind uint8

const (
	ImportActionInvalid   ImportActionKind = ImportActionKind(invgraph.ActionInvalid)   // 无效决策（零值失败关闭）
	ImportActionAdd       ImportActionKind = ImportActionKind(invgraph.ActionAdd)       // 新增资产
	ImportActionUnchanged ImportActionKind = ImportActionKind(invgraph.ActionUnchanged) // 与现有资产完全一致（幂等跳过）
	ImportActionConflict  ImportActionKind = ImportActionKind(invgraph.ActionConflict)  // 存在标识/别名/引用或合并环路冲突
)

// ParseImportActionKind 严格解析规范小写导入预检决策（"add"、"unchanged"、"conflict"）。
func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return invgraph.ParseEnumByName(raw, ImportActionAdd, ImportActionConflict, ImportActionInvalid, ImportActionKind.String, ErrInvalidImportBundle)
}
func (k ImportActionKind) IsValid() bool { return k >= ImportActionAdd && k <= ImportActionConflict }
func (k ImportActionKind) IsZero() bool  { return k == ImportActionInvalid }
func (k ImportActionKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "add", "unchanged", "conflict")
}
func (k ImportActionKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidImportBundle)
}
func (k ImportActionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *ImportActionKind) UnmarshalText(b []byte) error {
	return unmarshalText(k, b, ParseImportActionKind)
}

// ImportEntry 与 ImportReport 描述 PlanImport 产出的不可变确定性冲突与合并分析报告。
type (
	ImportEntry struct {
		AssetKind string           `json:"asset_kind"`
		AssetID   string           `json:"asset_id"`
		Action    ImportActionKind `json:"action"`
		Reason    string           `json:"reason,omitzero"`
	}
	ImportReport struct {
		SourceFormat   string          `json:"source_format"`
		AddCount       int             `json:"add_count"`
		UnchangedCount int             `json:"unchanged_count"`
		ConflictCount  int             `json:"conflict_count"`
		Entries        []ImportEntry   `json:"entries,omitzero"`
		Warnings       []ImportWarning `json:"warnings,omitzero"`
	}
)

// HasConflicts 报告导入合并计划是否存在任意冲突项。
func (r ImportReport) HasConflicts() bool { return r.ConflictCount > 0 }

// PlanImport 对现有资产图 existing 与导入包 bundle 执行纯函数确定性冲突与合并预检：
// 逐项分类 Host（含 Host.Alias 冲突）/Identity/Node，校验跨集合引用、别名碰撞、合并 ProxyJump DAG 与 KnownStores。
func PlanImport(existing Graph, bundle ImportBundle) (ImportReport, error) {
	if !existing.IsValid() {
		return ImportReport{}, ErrInvalidGraph
	}
	if !bundle.IsValid() {
		return ImportReport{}, ErrInvalidImportBundle
	}
	report := ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()}
	emit := func(d invgraph.ImportEntryData) {
		appendImportEntry(&report, ImportEntry{d.AssetKind, d.AssetID, ImportActionKind(d.Action), d.Reason})
	}
	availHosts := invgraph.ClassifyHostImport(existing.hosts, bundle.hosts, Host.ID, HostID.String, hostAliasString, Host.Equal, emit)
	availIdents := invgraph.ClassifyAssetSlice("identity", existing.identities, bundle.identities, Identity.ID, IdentityID.String, Identity.Equal, emit)
	mergedNodes := invgraph.ClassifyNodeImport(
		existing.nodes, bundle.nodes, Node.ID, NodeID.String,
		func(n Node) []string { return aliasStrings(n.aliases) },
		func(n Node) bool { return availHosts[n.hostRef] && availIdents[n.identityRef] },
		Node.Equal, emit,
	)
	if _, err := ValidateProxyDAG(mergedNodes, existing.openSSHNodes, DefaultMaxJumpDepth); err != nil {
		appendImportEntry(&report, ImportEntry{"graph", "proxy_dag", ImportActionConflict, err.Error()})
	}
	checkImportSecretStores(existing.knownStores, bundle, &report)
	return report, nil
}

func hostAliasString(h Host) (string, bool) {
	a, ok := h.alias.Get()
	if !ok {
		return "", false
	}
	return a.String(), true
}

func checkImportSecretStores(knownStores []string, bundle ImportBundle, report *ImportReport) {
	if len(knownStores) == 0 {
		return
	}
	refs, badOwner, ok := collectEntitySecretRefs(bundle.identities, bundle.nodes)
	if !ok {
		appendImportEntry(report, ImportEntry{"secret_store", badOwner, ImportActionConflict, "invalid_auth_method"})
		return
	}
	for _, sr := range refs {
		if !slices.Contains(knownStores, sr.Ref.Store()) {
			appendImportEntry(report, ImportEntry{"secret_store", sr.OwnerID, ImportActionConflict, "unknown_secret_store:" + sr.Ref.Store()})
		}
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
