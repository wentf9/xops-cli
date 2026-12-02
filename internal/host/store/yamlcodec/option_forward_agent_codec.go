package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ForwardAgentYAML 为 YAML vNext version: 2 中 options.forward_agent 的双兼容标量编解码器（ADR-019 A2）：
//   - 解码兼容历史布尔写法（!!bool: true/false）与 OpenSSH 字符串写法（!!str: yes/no/$ENV/自定义路径模板，
//     经 option.ParseForwardAgent 严格校验），其余节点类型与非法值一律失败关闭；
//   - 编码输出确定性规范形态：Disabled -> false、Default -> true、CustomPath -> string。
//
//xops:dto
type ForwardAgentYAML struct {
	spec option.ForwardAgentSpec
}

// 编译期接口契约断言，确保 ForwardAgentYAML 完整实现 yaml.Marshaler 与 yaml.Unmarshaler。
var (
	_ yaml.Marshaler   = ForwardAgentYAML{}
	_ yaml.Unmarshaler = (*ForwardAgentYAML)(nil)
)

// NewForwardAgentYAML 由经校验的 option.ForwardAgentSpec 构造 ForwardAgentYAML（无效零值失败关闭）。
func NewForwardAgentYAML(spec option.ForwardAgentSpec) (*ForwardAgentYAML, error) {
	if !spec.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	return &ForwardAgentYAML{spec: spec}, nil
}

// ForwardAgentYAMLFromBool 由布尔值构造默认启用（true）或显式禁用（false）的 ForwardAgentYAML。
func ForwardAgentYAMLFromBool(enabled bool) *ForwardAgentYAML {
	if enabled {
		return &ForwardAgentYAML{spec: option.DefaultForwardAgent()}
	}
	return &ForwardAgentYAML{spec: option.DisabledForwardAgent()}
}

// IsValid 报告当前 ForwardAgentYAML 是否持有有效的 ForwardAgentSpec（零值恒返回 false）。
func (f ForwardAgentYAML) IsValid() bool { return f.spec.IsValid() }

// Spec 返回内部不可变 option.ForwardAgentSpec 值对象。
func (f ForwardAgentYAML) Spec() option.ForwardAgentSpec { return f.spec }

// MarshalYAML 按 ADR-019 A2 规范将 ForwardAgentYAML 编码为确定性 YAML 标量：
// Disabled -> false、Default -> true、CustomPath -> 原始路径或 $ENV 字符串；无效零值失败关闭。
func (f ForwardAgentYAML) MarshalYAML() (any, error) {
	return ymlval.MarshalForwardAgentSpec(f.spec)
}

// UnmarshalYAML 双兼容解码 YAML 布尔（true->Default / false->Disabled）与字符串（经 option.ParseForwardAgent 校验），
// 拒绝非标量节点、非 bool/str 标签及非法值。
func (f *ForwardAgentYAML) UnmarshalYAML(node *yaml.Node) error {
	if f == nil || node == nil {
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	*f = ForwardAgentYAML{}
	spec, err := ymlval.UnmarshalForwardAgentYAML(node)
	if err != nil {
		return err
	}
	f.spec = spec
	return nil
}

func encodeForwardAgentYAML(opt algebraic.Option[option.ForwardAgentSpec]) *ForwardAgentYAML {
	spec, ok := opt.Get()
	if !ok || !spec.IsValid() {
		return nil
	}
	return &ForwardAgentYAML{spec: spec}
}
