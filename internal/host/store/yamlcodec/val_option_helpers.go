package yamlcodec

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

func applyOptVal[T any](l option.OptionLayer, p *T, set func(option.OptionLayer, T) option.OptionLayer) option.OptionLayer {
	if p == nil {
		return l
	}
	return set(l, *p)
}

func applyNonNegDuration(
	l option.OptionLayer,
	d *algebraic.Duration,
	name string,
	set func(option.OptionLayer, algebraic.Duration) option.OptionLayer,
) (option.OptionLayer, error) {
	if d == nil {
		return l, nil
	}
	if d.IsNegative() {
		return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", name))
	}
	return set(l, *d), nil
}

func applyOptStr[V any](
	l option.OptionLayer,
	raw string,
	parse func(string) (V, error),
	set func(option.OptionLayer, V) option.OptionLayer,
) (option.OptionLayer, error) {
	if raw == "" {
		return l, nil
	}
	v, err := parse(raw)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return set(l, v), nil
}

func applyOptDTO[S, V any](
	l option.OptionLayer,
	p *S,
	dec func(*S) (V, error),
	set func(option.OptionLayer, V) option.OptionLayer,
) (option.OptionLayer, error) {
	if p == nil {
		return l, nil
	}
	v, err := dec(p)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return set(l, v), nil
}

func marshalForwardAgentSpec(spec option.ForwardAgentSpec) (any, error) {
	if !spec.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	switch spec.Kind() {
	case option.ForwardAgentDisabled:
		return false, nil
	case option.ForwardAgentDefault:
		return true, nil
	case option.ForwardAgentCustomPath:
		return spec.Path(), nil
	default:
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
}

func unmarshalForwardAgentYAML(node *yaml.Node) (option.ForwardAgentSpec, error) {
	if node == nil {
		return option.UnsetForwardAgent(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	if node.Kind != yaml.ScalarNode {
		return option.UnsetForwardAgent(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.forward_agent"), i18n.BoundStr("value", node.ShortTag()))
	}
	switch node.ShortTag() {
	case "!!bool":
		var b bool
		if err := node.Decode(&b); err != nil {
			return option.UnsetForwardAgent(), i18n.WrapS(
				option.ErrInvalidOption,
				err,
				i18n.KeyHostYAMLInvalidFieldValue,
				i18n.Str("field", "options.forward_agent"),
				i18n.BoundStr("value", node.Value),
			)
		}
		if b {
			return option.DefaultForwardAgent(), nil
		}
		return option.DisabledForwardAgent(), nil
	case "!!str":
		return option.ParseForwardAgent(node.Value)
	default:
		return option.UnsetForwardAgent(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.forward_agent"), i18n.BoundStr("value", node.Value))
	}
}

func parseStrictSetPathEntries(items []string) ([]option.PathEntry, error) {
	entries := make([]option.PathEntry, 0, len(items))
	for _, raw := range items {
		if strings.TrimSpace(raw) != raw {
			return nil, i18n.EF(option.ErrInvalidPathList, i18n.KeyHostYAMLPathItemInvalid, i18n.BoundStr("entry", raw))
		}
		entry, err := option.ParsePathEntry(raw)
		if err != nil {
			return nil, i18n.WrapS(option.ErrInvalidPathList, err, i18n.KeyHostYAMLPathItemInvalid, i18n.BoundStr("entry", raw))
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
