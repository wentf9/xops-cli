// Package ymlval 为 internal/host/store/yamlcodec 提供无环、纯内存的 YAML vNext DTO 通用转换、
// 文本/端点/时长校验及选项层解码辅助函数（ADR-021 Phase 0 容量预拆叶包）。
//
// 核心架构与安全边界（LayerHostOther）：
//   - 仅依赖纯内存标准库、core/domain/**、core/ports、internal/i18n 与 go.yaml.in/yaml/v3；
//   - 严格零文件/网络 I/O、零 init()、零可变包级 var、零裸 go、零 //nolint:；
//   - 仅承载跨段共享的无状态 DTO 辅助，不反向导入父包 yamlcodec 或任何其他 host 适配器。
package ymlval

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ZeroVal 返回任意类型 T 的零值，用于在返回元组中消除样板零值声明。
func ZeroVal[T any]() (z T) { return z }

// PtrOf 返回值 v 的新指针副本，用于填充 YAML DTO 可选指针字段。
func PtrOf[T any](v T) *T { return &v }

// OptPtr 将 algebraic.Option[T] 转换为 YAML DTO 可选指针（None 返回 nil）。
func OptPtr[T any](o algebraic.Option[T]) *T {
	if v, ok := o.Get(); ok {
		return &v
	}
	return nil
}

// OptStr 将实现 fmt.Stringer 的可选值对象编码为字符串（None 返回空串）。
func OptStr[T fmt.Stringer](o algebraic.Option[T]) string {
	if v, ok := o.Get(); ok {
		return v.String()
	}
	return ""
}

// ParseOptional 在 raw 非空时调用 parse 解析为 Some(v)，空串直接返回 None。
func ParseOptional[T any](raw string, parse func(string) (T, error)) (algebraic.Option[T], error) {
	if raw == "" {
		return algebraic.None[T](), nil
	}
	v, err := parse(raw)
	if err != nil {
		return algebraic.None[T](), err
	}
	return algebraic.Some(v), nil
}

// EncodeMapValues 将切片确定性编码为按 keyFn 索引的 YAML DTO 映射（空切片返回 nil）。
func EncodeMapValues[T, V any](items []T, keyFn func(T) string, encFn func(T) (V, error)) (map[string]V, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]V, len(items))
	for _, it := range items {
		v, err := encFn(it)
		if err != nil {
			return nil, err
		}
		out[keyFn(it)] = v
	}
	return out, nil
}

// DecodeSortedMap 按字典序遍历 YAML 映射 m 并逐项解码，遇错附加配置节与键上下文。
func DecodeSortedMap[V, T any](section string, m map[string]V, decFn func(string, V) (T, error)) ([]T, error) {
	keys := slices.Sorted(maps.Keys(m))
	out := make([]T, 0, len(keys))
	for _, k := range keys {
		item, err := decFn(k, m[k])
		if err != nil {
			return nil, i18n.Wrap(err, i18n.KeyHostYAMLSectionKey, i18n.Str("section", section), i18n.BoundStr("key", k))
		}
		out = append(out, item)
	}
	return out, nil
}

// MapSliceErr 将切片逐项经 fn 映射转换，空切片返回 nil，任一项失败立即短路返回。
func MapSliceErr[S, D any](in []S, fn func(S) (D, error)) ([]D, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]D, len(in))
	for i, s := range in {
		v, err := fn(s)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// ToStrings 将实现 fmt.Stringer 的值切片编码为规范字符串切片（空切片返回 nil）。
func ToStrings[T fmt.Stringer](in []T) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = v.String()
	}
	return out
}

// FieldMask 将若干布尔字段存在性标记打包为位掩码，用于强判别式 DTO 互斥字段组合校验。
func FieldMask(flags ...bool) uint8 {
	var m uint8
	for i, f := range flags {
		if f {
			m |= 1 << i
		}
	}
	return m
}

// WrapSectionError 为无键配置节（如 dns、adhoc_rules、inventory.default_identity、sync_source）附加规范 YAML 配置节错误上下文。
func WrapSectionError(section string, err error) error {
	return i18n.Wrap(err, i18n.KeyHostYAMLSection, i18n.Str("section", section))
}

// WrapSectionIndexError 为列表型配置节的指定下标条目（如 adhoc_rules[0]）附加规范 YAML 列表索引错误上下文。
func WrapSectionIndexError(section string, index int, err error) error {
	return i18n.Wrap(err, i18n.KeyHostYAMLSectionIndex, i18n.Str("section", section), i18n.Int("index", index))
}

// RejectTrailingYAMLDocs 验证 YAML 解码流在主文档之后不存在任何尾随文档，违例返回包装 ports.ErrCorruptData 的错误。
func RejectTrailingYAMLDocs(dec *yaml.Decoder) error {
	var extra yaml.Node
	if err := dec.Decode(&extra); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostYAMLMultipleDocs)
	}
	return i18n.EF(ports.ErrCorruptData, i18n.KeyHostYAMLMultipleDocs)
}
