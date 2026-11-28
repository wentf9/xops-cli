package legacyschema

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

const (
	yamlNullTag   = "!!null"
	yamlBoolTag   = "!!bool"
	yamlIntTag    = "!!int"
	yamlStringTag = "!!str"
	maxYAMLDepth  = 64
)

// decodeSingleRootMapping 严格解码单一顶层映射 YAML 文档，拒绝空输入、多文档、锚点/别名及非映射根。
func decodeSingleRootMapping(raw []byte, sentinel error, rootSection string) (*yaml.Node, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, i18n.EF(sentinel, i18n.KeyMigrateSchemaEmptyInput)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, i18n.EF(sentinel, i18n.KeyMigrateSchemaEmptyInput)
		}
		return nil, i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaYAMLDecodeFailed)
	}
	if err := rejectTrailingDocs(dec, sentinel); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || isNullNode(doc.Content[0]) {
		return nil, i18n.EF(sentinel, i18n.KeyMigrateSchemaEmptyInput)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content)%2 != 0 {
		return nil, i18n.EF(sentinel, i18n.KeyMigrateSchemaRootMustBeMapping)
	}
	if err := checkNoAliases(root, rootSection, sentinel, 0); err != nil {
		return nil, err
	}
	return root, nil
}

func rejectTrailingDocs(dec *yaml.Decoder, sentinel error) error {
	var extra yaml.Node
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaMultipleDocs)
	}
	return i18n.EF(sentinel, i18n.KeyMigrateSchemaMultipleDocs)
}

func checkNoAliases(node *yaml.Node, section string, sentinel error, depth int) error {
	if node == nil {
		return nil
	}
	if depth > maxYAMLDepth {
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaYAMLDecodeFailed)
	}
	if node.Kind == yaml.AliasNode || node.Anchor != "" || node.Tag == "!!merge" {
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaAliasForbidden, i18n.BoundStr("section", section))
	}
	for _, child := range node.Content {
		if err := checkNoAliases(child, section, sentinel, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func isNullNode(node *yaml.Node) bool {
	return node == nil || (node.Kind == yaml.ScalarNode && node.ShortTag() == yamlNullTag)
}

// iterMapping 严格遍历映射节点，检测非标量键与重复键后按序回调。
func iterMapping(node *yaml.Node, section string, sentinel error, fn func(key string, val *yaml.Node, line int) error) error {
	if node == nil || node.Kind != yaml.MappingNode || len(node.Content)%2 != 0 {
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "mapping"), i18n.BoundStr("section", section))
	}
	seen := make(map[string]struct{}, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		kNode := node.Content[i]
		vNode := node.Content[i+1]
		if kNode == nil || kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != yamlStringTag {
			return i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
				i18n.Str("field", "key"), i18n.BoundStr("section", section))
		}
		key := kNode.Value
		if _, dup := seen[key]; dup {
			return i18n.EF(sentinel, i18n.KeyMigrateSchemaDuplicateKey,
				i18n.BoundStr("key", key), i18n.BoundStr("section", section))
		}
		seen[key] = struct{}{}
		if err := fn(key, vNode, kNode.Line); err != nil {
			return err
		}
	}
	return nil
}

func decodeStringField(val *yaml.Node, section, field string, sentinel error, dst *string) error {
	s, err := decodeStringScalar(val, section, field, sentinel)
	if err != nil {
		return err
	}
	*dst = s
	return nil
}

func decodeBoolField(val *yaml.Node, section, field string, sentinel error, dst *bool) error {
	b, err := decodeBoolScalar(val, section, field, sentinel)
	if err != nil {
		return err
	}
	*dst = b
	return nil
}

func decodeStringSliceField(val *yaml.Node, section, field string, sentinel error, dst *[]string) error {
	list, err := decodeStringSlice(val, section, field, sentinel)
	if err != nil {
		return err
	}
	*dst = list
	return nil
}

func decodeAliasSliceField(val *yaml.Node, section, field string, sentinel error, dst *[]string) error {
	list, err := decodeAliasSlice(val, section, field, sentinel)
	if err != nil {
		return err
	}
	*dst = list
	return nil
}

func decodeStringScalar(val *yaml.Node, section, field string, sentinel error) (string, error) {
	if isNullNode(val) {
		return "", nil
	}
	if val.Kind != yaml.ScalarNode || val.ShortTag() != yamlStringTag {
		return "", i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return val.Value, nil
}

func decodeAnyScalarAsString(val *yaml.Node, section, field string, sentinel error) (string, error) {
	if isNullNode(val) {
		return "", nil
	}
	if val.Kind != yaml.ScalarNode {
		return "", i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return val.Value, nil
}

func decodeBoolScalar(val *yaml.Node, section, field string, sentinel error) (bool, error) {
	if isNullNode(val) {
		return false, nil
	}
	if val.Kind != yaml.ScalarNode || val.ShortTag() != yamlBoolTag {
		return false, i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	var out bool
	if err := val.Decode(&out); err != nil {
		return false, i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return out, nil
}

func decodeIntScalar(val *yaml.Node, section, field string, sentinel error) (int, error) {
	if val == nil || val.Kind != yaml.ScalarNode || val.ShortTag() != yamlIntTag {
		return 0, i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	var out int
	if err := val.Decode(&out); err != nil {
		return 0, i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return out, nil
}

func decodeInt64Scalar(val *yaml.Node, section, field string, sentinel error) (int64, error) {
	if val == nil || val.Kind != yaml.ScalarNode || val.ShortTag() != yamlIntTag {
		return 0, i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	var out int64
	if err := val.Decode(&out); err != nil {
		return 0, i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return out, nil
}

func decodeUintScalar(val *yaml.Node, section, field string, sentinel error) (uint, error) {
	if isNullNode(val) {
		return 0, nil
	}
	if val.Kind != yaml.ScalarNode || val.ShortTag() != yamlIntTag {
		return 0, i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	var out uint
	if err := val.Decode(&out); err != nil {
		return 0, i18n.WrapS(sentinel, err, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	return out, nil
}

func decodePortScalar(val *yaml.Node, hostName string) (uint16, error) {
	if val == nil || val.Kind != yaml.ScalarNode || val.ShortTag() != yamlIntTag {
		raw := ""
		if val != nil {
			raw = val.Value
		}
		return 0, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidPort,
			i18n.BoundStr("port", raw), i18n.BoundStr("host", hostName))
	}
	parsed, err := strconv.ParseInt(val.Value, 0, 64)
	if err != nil || parsed < 0 || parsed > 65535 {
		return 0, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidPort,
			i18n.BoundStr("port", val.Value), i18n.BoundStr("host", hostName))
	}
	return uint16(parsed), nil
}

func decodeDurationField(val *yaml.Node, section, field string, sentinel error, requirePositive bool, dst *algebraic.Option[algebraic.Duration]) error {
	if isNullNode(val) {
		*dst = algebraic.None[algebraic.Duration]()
		return nil
	}
	raw, err := decodeStringScalar(val, section, field, sentinel)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		*dst = algebraic.None[algebraic.Duration]()
		return nil
	}
	dur, err := algebraic.ParseDuration(trimmed)
	if err != nil || dur.IsNegative() || (requirePositive && !dur.IsPositive()) {
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidDuration,
			i18n.BoundStr("value", raw), i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	*dst = algebraic.Some(dur)
	return nil
}

func decodeStringSlice(val *yaml.Node, section, field string, sentinel error) ([]string, error) {
	if isNullNode(val) {
		return nil, nil
	}
	if val.Kind != yaml.SequenceNode {
		return nil, i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidField,
			i18n.BoundStr("field", field), i18n.BoundStr("section", section))
	}
	out := make([]string, 0, len(val.Content))
	for _, elem := range val.Content {
		s, err := decodeStringScalar(elem, section, field, sentinel)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// decodeAliasSlice 兼容单字符串标量（alias: web1）与字符串列表（alias: [web1, web2]）。
func decodeAliasSlice(val *yaml.Node, section, field string, sentinel error) ([]string, error) {
	if isNullNode(val) {
		return nil, nil
	}
	if val.Kind == yaml.ScalarNode {
		s, err := decodeStringScalar(val, section, field, sentinel)
		if err != nil {
			return nil, err
		}
		if s == "" {
			return nil, nil
		}
		return []string{s}, nil
	}
	return decodeStringSlice(val, section, field, sentinel)
}

func decodeExecutionNode(val *yaml.Node, section string, sentinel error, unknowns *[]UnknownField) (*LegacyExecutionConfig, error) {
	if isNullNode(val) {
		return nil, nil
	}
	var cfg LegacyExecutionConfig
	err := iterMapping(val, section, sentinel, func(key string, v *yaml.Node, line int) error {
		return applyExecutionField(&cfg, key, v, line, section, sentinel, unknowns)
	})
	if err != nil {
		return nil, err
	}
	if err := validateExecutionValues(cfg, section, sentinel); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func applyExecutionField(cfg *LegacyExecutionConfig, key string, v *yaml.Node, line int, section string, sentinel error, unknowns *[]UnknownField) error {
	switch key {
	case "interpreter":
		s, err := decodeStringScalar(v, section, "interpreter", sentinel)
		if err != nil {
			return err
		}
		cfg.Interpreter = s
	case "launch_dialect":
		s, err := decodeStringScalar(v, section, "launch_dialect", sentinel)
		if err != nil {
			return err
		}
		cfg.LaunchDialect = s
	case "login":
		if isNullNode(v) {
			return nil
		}
		b, err := decodeBoolScalar(v, section, "login", sentinel)
		if err != nil {
			return err
		}
		cfg.Login = &b
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
	}
	return nil
}

func validateExecutionValues(cfg LegacyExecutionConfig, section string, sentinel error) error {
	switch cfg.Interpreter {
	case "", "server", "bash", "sh", "zsh", "fish", "csh", "tcsh", "powershell", "pwsh", "cmd":
	default:
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", cfg.Interpreter), i18n.Str("field", "interpreter"), i18n.BoundStr("section", section))
	}
	switch cfg.LaunchDialect {
	case "", "unknown", "posix", "fish", "csh", "powershell", "cmd":
	default:
		return i18n.EF(sentinel, i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", cfg.LaunchDialect), i18n.Str("field", "launch_dialect"), i18n.BoundStr("section", section))
	}
	return nil
}

func sortUnknownFields(fields []UnknownField) []UnknownField {
	if len(fields) == 0 {
		return nil
	}
	slices.SortFunc(fields, func(a, b UnknownField) int {
		if c := cmp.Compare(a.Section, b.Section); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Field, b.Field)
	})
	return fields
}
