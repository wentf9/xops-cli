package invval

import (
	"encoding/json/jsontext"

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

type importWarningWire struct {
	Code    string `json:"code"`
	Subject string `json:"subject,omitzero"`
	Message string `json:"message"`
}

// MarshalJSONTo 与 UnmarshalJSONFrom 为 ImportWarning 提供 Go 1.27 JSON/v2 确定性编解码（不序列化内存态 localized）。
func (w ImportWarning) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, w.IsValid(), ErrInvalidImportBundle, importWarningWire{w.code, w.subject, w.message})
}

func (w *ImportWarning) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSON(w, d, ErrInvalidImportBundle, func(wire importWarningWire) (ImportWarning, error) {
		return NewImportWarning(wire.Code, wire.Subject, wire.Message)
	})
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
	ImportActionConflict  ImportActionKind = ImportActionKind(invgraph.ActionConflict)  // 存在标识/别名/引用、人工实体、凭据保护或合并环路冲突
	ImportActionUpdate    ImportActionKind = ImportActionKind(invgraph.ActionUpdate)    // 更新已存在的同源托管资产
	ImportActionPrune     ImportActionKind = ImportActionKind(invgraph.ActionPrune)     // 两阶段安全裁剪源中已消失的同源托管资产
)

// ParseImportActionKind 严格解析规范小写导入预检决策（"add"、"unchanged"、"conflict"、"update"、"prune"）。
func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return invgraph.ParseEnumByName(raw, ImportActionAdd, ImportActionPrune, ImportActionInvalid, ImportActionKind.String, ErrInvalidImportBundle)
}

func (k ImportActionKind) IsValid() bool  { return k >= ImportActionAdd && k <= ImportActionPrune }
func (k ImportActionKind) IsZero() bool   { return k == ImportActionInvalid }
func (k ImportActionKind) String() string { return invgraph.ImportActionName(uint8(k)) }
func (k ImportActionKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidImportBundle)
}
func (k ImportActionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *ImportActionKind) UnmarshalText(b []byte) error {
	return unmarshalText(k, b, ParseImportActionKind)
}

// ImportSyncMode 标识声明式资产导入/同步模式；零值 ImportSyncInvalid 失败关闭（R-M3）。
//
//xops:opaque
//xops:failclosed
type ImportSyncMode uint8

const (
	ImportSyncInvalid ImportSyncMode = iota // 无效同步模式（零值失败关闭）
	ImportSyncAddOnly                       // 仅新增不修改已有资产（默认只增模式）
	ImportSyncUpsert                        // 新增并更新匹配同源的托管资产（不裁剪）
	ImportSyncPrune                         // 新增、更新并两阶段安全裁剪消失的同源资产
)

// ParseImportSyncMode 严格解析规范小写同步模式文本（"add_only"、"upsert"、"prune"）。
func ParseImportSyncMode(raw string) (ImportSyncMode, error) {
	return invgraph.ParseEnumByName(raw, ImportSyncAddOnly, ImportSyncPrune, ImportSyncInvalid, ImportSyncMode.String, ErrInvalidImportBundle)
}

func (m ImportSyncMode) IsValid() bool { return m >= ImportSyncAddOnly && m <= ImportSyncPrune }
func (m ImportSyncMode) IsZero() bool  { return m == ImportSyncInvalid }
func (m ImportSyncMode) String() string {
	return invgraph.EnumName(uint8(m), "invalid", "invalid", "add_only", "upsert", "prune")
}
func (m ImportSyncMode) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, m.IsValid(), m.String(), ErrInvalidImportBundle)
}
func (m ImportSyncMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *ImportSyncMode) UnmarshalText(b []byte) error {
	return unmarshalText(m, b, ParseImportSyncMode)
}

// ImportMergePolicy 控制声明式同步更新同源实体时的格式感知合并策略；零值 ImportMergeInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type ImportMergePolicy uint8

const (
	ImportMergeInvalid            ImportMergePolicy = iota // 无效合并策略（零值失败关闭）
	ImportMergePreserveManual                              // 无条件保留人工维护字段（OpenSSH 默认策略）
	ImportMergeSyncNativeMetadata                          // 允许源覆盖原生 tags/aliases/description 列（CSV 默认策略）
)

// ParseImportMergePolicy 严格解析规范小写合并策略文本（"preserve_manual"、"sync_native_metadata"）。
func ParseImportMergePolicy(raw string) (ImportMergePolicy, error) {
	return invgraph.ParseEnumByName(raw, ImportMergePreserveManual, ImportMergeSyncNativeMetadata, ImportMergeInvalid, ImportMergePolicy.String, ErrInvalidImportBundle)
}

func (p ImportMergePolicy) IsValid() bool {
	return p >= ImportMergePreserveManual && p <= ImportMergeSyncNativeMetadata
}
func (p ImportMergePolicy) IsZero() bool { return p == ImportMergeInvalid }
func (p ImportMergePolicy) String() string {
	return invgraph.EnumName(uint8(p), "invalid", "invalid", "preserve_manual", "sync_native_metadata")
}
func (p ImportMergePolicy) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, p.IsValid(), p.String(), ErrInvalidImportBundle)
}
func (p ImportMergePolicy) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *ImportMergePolicy) UnmarshalText(b []byte) error {
	return unmarshalText(p, b, ParseImportMergePolicy)
}

// ImportEntry 与 ImportReport 描述 PlanImport / PlanImportWithOptions 产出的不可变确定性冲突与同步分析报告。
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
		UpdateCount    int             `json:"update_count"`
		PruneCount     int             `json:"prune_count"`
		UnchangedCount int             `json:"unchanged_count"`
		ConflictCount  int             `json:"conflict_count"`
		Entries        []ImportEntry   `json:"entries,omitzero"`
		Warnings       []ImportWarning `json:"warnings,omitzero"`
	}
)

// HasConflicts 报告导入合并计划是否存在任意冲突项。
func (r ImportReport) HasConflicts() bool { return r.ConflictCount > 0 }

// HasChanges 报告导入合并计划是否存在任意新增、更新或裁剪变更。
func (r ImportReport) HasChanges() bool {
	return r.AddCount > 0 || r.UpdateCount > 0 || r.PruneCount > 0
}
