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
	ImportActionConflict  ImportActionKind = ImportActionKind(invgraph.ActionConflict)  // 存在标识/别名/引用或合并环路冲突
)

// ParseImportActionKind 严格解析规范小写导入预检决策（"add"、"unchanged"、"conflict"）。
func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return invgraph.ParseEnumByName(raw, ImportActionAdd, ImportActionConflict, ImportActionInvalid, ImportActionKind.String, ErrInvalidImportBundle)
}

func (k ImportActionKind) IsValid() bool  { return k >= ImportActionAdd && k <= ImportActionConflict }
func (k ImportActionKind) IsZero() bool   { return k == ImportActionInvalid }
func (k ImportActionKind) String() string { return invgraph.ImportActionName(uint8(k)) }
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
