package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ForwardX11TimeoutYAML wraps an optional ForwardX11Timeout duration for YAML v2.
// Unlike *algebraic.Duration (whose IsZero() satisfies yaml.IsZeroer and causes
// yaml/v3 omitempty to silently drop explicit 0s), ForwardX11TimeoutYAML omits
// only when the pointer is nil and preserves explicit 0s (disabled timeout) across
// encode/decode round-trips.
//
//xops:dto
type ForwardX11TimeoutYAML struct {
	dur   algebraic.Duration
	valid bool
}

var (
	_ yaml.Marshaler   = ForwardX11TimeoutYAML{}
	_ yaml.Unmarshaler = (*ForwardX11TimeoutYAML)(nil)
)

func NewForwardX11TimeoutYAML(d algebraic.Duration) (*ForwardX11TimeoutYAML, error) {
	if !option.IsValidForwardX11Timeout(d) {
		return nil, i18n.EF(
			option.ErrInvalidOption,
			i18n.KeyHostYAMLInvalidFieldValue,
			i18n.Str("field", "options.forward_x11_timeout"),
			i18n.BoundStr("value", d.String()),
		)
	}
	return &ForwardX11TimeoutYAML{dur: d, valid: true}, nil
}

func (f ForwardX11TimeoutYAML) IsValid() bool {
	return f.valid && option.IsValidForwardX11Timeout(f.dur)
}

func (f ForwardX11TimeoutYAML) Duration() algebraic.Duration {
	return algebraic.OrZero(f.IsValid(), f.dur)
}

func (f ForwardX11TimeoutYAML) MarshalYAML() (any, error) {
	if !f.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_x11_timeout"))
	}
	return f.dur.String(), nil
}

func (f *ForwardX11TimeoutYAML) UnmarshalYAML(node *yaml.Node) error {
	if f == nil || node == nil {
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_x11_timeout"))
	}
	*f = ForwardX11TimeoutYAML{}
	if node.Kind != yaml.ScalarNode {
		return i18n.EF(
			option.ErrInvalidOption,
			i18n.KeyHostYAMLInvalidFieldValue,
			i18n.Str("field", "options.forward_x11_timeout"),
			i18n.BoundStr("value", node.ShortTag()),
		)
	}
	if node.ShortTag() != "!!str" {
		return i18n.EF(
			option.ErrInvalidOption,
			i18n.KeyHostYAMLInvalidFieldValue,
			i18n.Str("field", "options.forward_x11_timeout"),
			i18n.BoundStr("value", node.Value),
		)
	}
	d, err := option.ParseForwardX11Timeout(node.Value)
	if err != nil {
		return err
	}
	f.dur = d
	f.valid = true
	return nil
}

func encodeForwardX11TimeoutYAML(opt algebraic.Option[algebraic.Duration]) *ForwardX11TimeoutYAML {
	d, ok := opt.Get()
	if !ok || !option.IsValidForwardX11Timeout(d) {
		return nil
	}
	return &ForwardX11TimeoutYAML{dur: d, valid: true}
}
