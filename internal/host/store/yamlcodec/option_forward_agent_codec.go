package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

//xops:dto
type ForwardAgentYAML struct {
	spec option.ForwardAgentSpec
}

var (
	_ yaml.Marshaler   = ForwardAgentYAML{}
	_ yaml.Unmarshaler = (*ForwardAgentYAML)(nil)
)

func NewForwardAgentYAML(spec option.ForwardAgentSpec) (*ForwardAgentYAML, error) {
	if !spec.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	return &ForwardAgentYAML{spec: spec}, nil
}

func ForwardAgentYAMLFromBool(enabled bool) *ForwardAgentYAML {
	if enabled {
		return &ForwardAgentYAML{spec: option.DefaultForwardAgent()}
	}
	return &ForwardAgentYAML{spec: option.DisabledForwardAgent()}
}

func (f ForwardAgentYAML) IsValid() bool { return f.spec.IsValid() }

func (f ForwardAgentYAML) Spec() option.ForwardAgentSpec { return f.spec }

func (f ForwardAgentYAML) MarshalYAML() (any, error) {
	return marshalForwardAgentSpec(f.spec)
}

func (f *ForwardAgentYAML) UnmarshalYAML(node *yaml.Node) error {
	if f == nil || node == nil {
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	*f = ForwardAgentYAML{}
	spec, err := unmarshalForwardAgentYAML(node)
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
