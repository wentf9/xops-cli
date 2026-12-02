package invval

import (
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

// SyncSourceSpec 是构造不可变同步来源元数据 SyncSource 的显式入参规格（ADR-021 R-B8）。
type SyncSourceSpec struct {
	Format     string // 来源格式名（如 "openssh"、"csv"）
	SourceKey  string // 规范根同步作用域键（如规范根路径或显式 --sync-source 标识）
	ExternalID string // 外部源内稳定主键标识（如 OpenSSH Host 原始别名或 CSV 行主键）
	OriginFile string // 可选展示字段：实际来源子文件路径（不参与同源身份判等）
}

// SyncScope 表示声明式导入同步的规范根作用域 (Format, SourceKey)；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type SyncScope struct {
	format    string
	sourceKey string
	valid     bool
}

// NewSyncScope 校验并规范化格式名与根同步作用域键，构造不可变 SyncScope。
func NewSyncScope(format, sourceKey string) (SyncScope, error) {
	fmtName, err := invgraph.ValidateSourceFormat(format, ErrInvalidID, ErrInvalidSyncSource)
	if err != nil {
		return SyncScope{}, err
	}
	key, err := invgraph.ValidateSyncText(sourceKey, invgraph.MaxKeyPathBytes, true, "source_key", ErrInvalidSyncSource)
	if err != nil {
		return SyncScope{}, err
	}
	return SyncScope{format: fmtName, sourceKey: key, valid: true}, nil
}

func (s SyncScope) IsValid() bool     { return s.valid && s.format != "" && s.sourceKey != "" }
func (s SyncScope) IsZero() bool      { return !s.IsValid() }
func (s SyncScope) Format() string    { return pickIf(s.IsValid(), s.format, "") }
func (s SyncScope) SourceKey() string { return pickIf(s.IsValid(), s.sourceKey, "") }

// Equal 严格比对两个 SyncScope 是否均有效且 (Format, SourceKey) 完全相等。
func (s SyncScope) Equal(o SyncScope) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey
}

// Matches 报告 SyncSource 是否归属当前规范根同步作用域 (Format, SourceKey)。
func (s SyncScope) Matches(src SyncSource) bool {
	return s.IsValid() && src.IsValid() && s.format == src.format && s.sourceKey == src.sourceKey
}

type syncScopeWire struct {
	Format    string `json:"format"`
	SourceKey string `json:"source_key"`
}

// MarshalJSONTo 与 UnmarshalJSONFrom 为 SyncScope 提供 Go 1.27 JSON/v2 严格编解码（零值失败关闭）。
func (s SyncScope) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, s.IsValid(), ErrInvalidSyncSource, syncScopeWire{s.format, s.sourceKey})
}
func (s *SyncScope) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, d, ErrInvalidSyncSource, func(w syncScopeWire) (SyncScope, error) {
		return NewSyncScope(w.Format, w.SourceKey)
	})
}

// SyncSource 表示挂载于托管资产上的纯元数据声明式同步来源（运行期零触盘，ADR-021 R-B8）；零值恒无效并失败关闭。
//
// 同源身份由三元组 (Format, SourceKey, ExternalID) 唯一确定；OriginFile 仅为展示与溯源辅助字段，
// 变更 Include 子文件路径时不影响 SameOrigin 稳定性与 --prune 作用域判定。
//
//xops:opaque
//xops:failclosed
type SyncSource struct {
	format     string
	sourceKey  string
	externalID string
	originFile string
	valid      bool
}

// NewSyncSource 校验并规范化四元组字段，构造不可变 SyncSource。
func NewSyncSource(spec SyncSourceSpec) (SyncSource, error) {
	scope, err := NewSyncScope(spec.Format, spec.SourceKey)
	if err != nil {
		return SyncSource{}, err
	}
	extID, err := invgraph.ValidateSyncText(spec.ExternalID, invgraph.MaxSyncExternalIDBytes, true, "external_id", ErrInvalidSyncSource)
	if err != nil {
		return SyncSource{}, err
	}
	originFile, err := invgraph.ValidateSyncText(spec.OriginFile, invgraph.MaxKeyPathBytes, false, "origin_file", ErrInvalidSyncSource)
	if err != nil {
		return SyncSource{}, err
	}
	return SyncSource{scope.format, scope.sourceKey, extID, originFile, true}, nil
}

func (s SyncSource) IsValid() bool {
	return s.valid && s.format != "" && s.sourceKey != "" && s.externalID != ""
}
func (s SyncSource) IsZero() bool       { return !s.IsValid() }
func (s SyncSource) Format() string     { return pickIf(s.IsValid(), s.format, "") }
func (s SyncSource) SourceKey() string  { return pickIf(s.IsValid(), s.sourceKey, "") }
func (s SyncSource) ExternalID() string { return pickIf(s.IsValid(), s.externalID, "") }
func (s SyncSource) OriginFile() string { return pickIf(s.IsValid(), s.originFile, "") }

// Scope 提取当前 SyncSource 对应的规范根同步作用域 (Format, SourceKey)。
func (s SyncSource) Scope() SyncScope {
	return pickIf(s.IsValid(), SyncScope{s.format, s.sourceKey, true}, SyncScope{})
}

// Equal 严格按值比对两个 SyncSource 的全部字段（含 OriginFile）；任一无效恒返回 false。
func (s SyncSource) Equal(o SyncSource) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey && s.externalID == o.externalID && s.originFile == o.originFile
}

// SameOrigin 按同源三元组 (Format, SourceKey, ExternalID) 比对两个 SyncSource 是否指向同一外部实体（忽略展示字段 OriginFile）。
func (s SyncSource) SameOrigin(o SyncSource) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && s.sourceKey == o.sourceKey && s.externalID == o.externalID
}

// MatchesScope 报告 SyncSource 是否归属给定的 (format, sourceKey) 根同步作用域（先拦截控制字符，再规范化 format 与首尾空格）。
func (s SyncSource) MatchesScope(format, sourceKey string) bool {
	if !s.IsValid() || invgraph.HasForbiddenText(format) || invgraph.HasForbiddenText(sourceKey) {
		return false
	}
	f, k := strings.ToLower(strings.TrimSpace(format)), strings.TrimSpace(sourceKey)
	return f != "" && k != "" && s.format == f && s.sourceKey == k
}

// InScope 报告 SyncSource 是否归属强类型根同步作用域 scope。
func (s SyncSource) InScope(scope SyncScope) bool { return scope.Matches(s) }

type syncSourceWire struct {
	Format     string `json:"format"`
	SourceKey  string `json:"source_key"`
	ExternalID string `json:"external_id"`
	OriginFile string `json:"origin_file,omitzero"`
}

// MarshalJSONTo 与 UnmarshalJSONFrom 为 SyncSource 提供 Go 1.27 JSON/v2 严格编解码（零值失败关闭）。
func (s SyncSource) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, s.IsValid(), ErrInvalidSyncSource, syncSourceWire{s.format, s.sourceKey, s.externalID, s.originFile})
}
func (s *SyncSource) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, d, ErrInvalidSyncSource, func(w syncSourceWire) (SyncSource, error) {
		return NewSyncSource(SyncSourceSpec(w))
	})
}
