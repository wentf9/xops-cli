package playbookcodec

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type kvNode struct {
	keyNode *yaml.Node
	valNode *yaml.Node
}

func mappingEntries(n *yaml.Node) ([]string, map[string]kvNode) {
	keys := make([]string, 0, len(n.Content)/2)
	entries := make(map[string]kvNode, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		keys = append(keys, k)
		entries[k] = kvNode{keyNode: n.Content[i], valNode: n.Content[i+1]}
	}
	return keys, entries
}

func topLevelAllowedKeys() []string {
	return []string{"version", "id", "name", "description", "on_error", "target", "settings", "vars", "steps", "digest"}
}

func targetAllowedKeys() []string {
	return []string{"all", "nodes", "tags", "exclude_nodes", "exclude_tags"}
}

func settingsAllowedKeys() []string {
	return []string{"concurrency", "timeout", "execution", "privilege"}
}

func stepAllowedKeys() []string {
	return []string{"id", "name", "action", "on_error", "when_tags", "retries", "retry_delay"}
}

func symlinkAllowedValues() []string {
	return []string{"reject", "contained_relative", "follow_operator_source"}
}

func prevalidatePlaybookNode(root *yaml.Node) error {
	keys, entries := mappingEntries(root)
	allowedList := topLevelAllowedKeys()
	allowedTop := strings.Join(allowedList[:len(allowedList)-1], ", ")
	for _, k := range keys {
		if !slices.Contains(allowedList, k) {
			kn := entries[k].keyNode
			return i18n.E(i18n.KeyCLIPlaybookUnknownField,
				i18n.Int("line", kn.Line), i18n.Int("col", kn.Column),
				i18n.BoundStr("path", k), i18n.BoundStr("allowed", allowedTop),
			)
		}
	}
	if err := checkMissingTopFields(entries); err != nil {
		return err
	}
	if err := validateVersionNode(entries["version"].valNode); err != nil {
		return err
	}
	if err := validateOnErrorNode("on_error", entries["on_error"].valNode); err != nil {
		return err
	}
	if err := validateTargetNode(entries["target"].valNode); err != nil {
		return err
	}
	if sEntry, ok := entries["settings"]; ok {
		if err := validateSettingsNode(sEntry.valNode); err != nil {
			return err
		}
	}
	return validateStepsNode(entries["steps"].valNode)
}

func checkMissingTopFields(entries map[string]kvNode) error {
	required := []struct {
		key  string
		hint string
	}{
		{"version", "version (=2)"},
		{"id", "id"},
		{"name", "name"},
		{"on_error", "on_error (" + strings.Join(playbook.AllowedOnErrorPolicies(), "|") + ")"},
		{"target", "target"},
		{"steps", "steps"},
	}
	var missing []string
	for _, r := range required {
		kv, ok := entries[r.key]
		if !ok || kv.valNode == nil || kv.valNode.Tag == "!!null" {
			missing = append(missing, r.hint)
		}
	}
	if len(missing) > 0 {
		return i18n.E(i18n.KeyCLIPlaybookMissingFields, i18n.BoundStr("fields", strings.Join(missing, ", ")))
	}
	return nil
}

func validateVersionNode(v *yaml.Node) error {
	if v.Kind != yaml.ScalarNode || v.Tag != "!!int" || v.Value != "2" {
		return i18n.E(i18n.KeyCLIPlaybookInvalidVersion,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("value", describeNodeValue(v)),
		)
	}
	return nil
}

func validateOnErrorNode(path string, v *yaml.Node) error {
	allowed := strings.Join(playbook.AllowedOnErrorPolicies(), ", ")
	if v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
		return i18n.E(i18n.KeyCLIPlaybookInvalidEnum,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", path), i18n.BoundStr("value", describeNodeValue(v)), i18n.BoundStr("allowed", allowed),
		)
	}
	if _, err := playbook.ParseOnErrorPolicy(v.Value); err != nil {
		return i18n.E(i18n.KeyCLIPlaybookInvalidEnum,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", path), i18n.BoundStr("value", fmt.Sprintf("%q", v.Value)), i18n.BoundStr("allowed", allowed),
		)
	}
	return nil
}

func validateTargetNode(v *yaml.Node) error {
	if v.Kind != yaml.MappingNode {
		return i18n.E(i18n.KeyCLIPlaybookExpectedObject,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", "target"), i18n.BoundStr("example", "{nodes: [ubuntu]}"),
			i18n.BoundStr("got", describeNodeValue(v)),
		)
	}
	keys, entries := mappingEntries(v)
	allowedList := targetAllowedKeys()
	allowed := strings.Join(allowedList, ", ")
	for _, k := range keys {
		if !slices.Contains(allowedList, k) {
			kn := entries[k].keyNode
			return i18n.E(i18n.KeyCLIPlaybookUnknownField,
				i18n.Int("line", kn.Line), i18n.Int("col", kn.Column),
				i18n.BoundStr("path", "target."+k), i18n.BoundStr("allowed", allowed),
			)
		}
	}
	hasAll := entries["all"].valNode != nil && entries["all"].valNode.Tag == "!!bool" && entries["all"].valNode.Value == "true"
	hasNodes := entries["nodes"].valNode != nil && entries["nodes"].valNode.Kind == yaml.SequenceNode && len(entries["nodes"].valNode.Content) > 0
	hasTags := entries["tags"].valNode != nil && entries["tags"].valNode.Kind == yaml.SequenceNode && len(entries["tags"].valNode.Content) > 0
	if !hasAll && !hasNodes && !hasTags {
		return i18n.E(i18n.KeyCLIPlaybookTargetEmpty, i18n.Int("line", v.Line), i18n.Int("col", v.Column))
	}
	return nil
}

func validateSettingsNode(v *yaml.Node) error {
	if v.Kind != yaml.MappingNode {
		return i18n.E(i18n.KeyCLIPlaybookExpectedObject,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", "settings"), i18n.BoundStr("example", "{concurrency: 4, timeout: 5m}"),
			i18n.BoundStr("got", describeNodeValue(v)),
		)
	}
	keys, entries := mappingEntries(v)
	allowedList := settingsAllowedKeys()
	allowed := strings.Join(allowedList, ", ")
	for _, k := range keys {
		if !slices.Contains(allowedList, k) {
			kn := entries[k].keyNode
			return i18n.E(i18n.KeyCLIPlaybookUnknownField,
				i18n.Int("line", kn.Line), i18n.Int("col", kn.Column),
				i18n.BoundStr("path", "settings."+k), i18n.BoundStr("allowed", allowed),
			)
		}
	}
	return nil
}

func validateStepsNode(v *yaml.Node) error {
	if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
		return i18n.E(i18n.KeyCLIPlaybookExpectedArray,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", "steps"), i18n.BoundStr("got", describeNodeValue(v)),
		)
	}
	allowedList := stepAllowedKeys()
	allowedStep := strings.Join(allowedList, ", ")
	for i, item := range v.Content {
		if err := validateSingleStepNode(fmt.Sprintf("steps[%d]", i), item, allowedList, allowedStep); err != nil {
			return err
		}
	}
	return nil
}

func validateSingleStepNode(stepPath string, item *yaml.Node, allowedList []string, allowedStep string) error {
	if item.Kind != yaml.MappingNode {
		return i18n.E(i18n.KeyCLIPlaybookExpectedObject,
			i18n.Int("line", item.Line), i18n.Int("col", item.Column),
			i18n.BoundStr("path", stepPath), i18n.BoundStr("example", `{id: step-1, action: {kind: shell, command: "..."}}`),
			i18n.BoundStr("got", describeNodeValue(item)),
		)
	}
	keys, entries := mappingEntries(item)
	for _, k := range keys {
		if !slices.Contains(allowedList, k) {
			kn := entries[k].keyNode
			return i18n.E(i18n.KeyCLIPlaybookUnknownField,
				i18n.Int("line", kn.Line), i18n.Int("col", kn.Column),
				i18n.BoundStr("path", stepPath+"."+k), i18n.BoundStr("allowed", allowedStep),
			)
		}
	}
	if err := checkStepRequiredFields(stepPath, item, entries); err != nil {
		return err
	}
	if oe, ok := entries["on_error"]; ok {
		if err := validateOnErrorNode(stepPath+".on_error", oe.valNode); err != nil {
			return err
		}
	}
	return validateActionNode(stepPath+".action", entries["action"].valNode, 0, false)
}

func checkStepRequiredFields(stepPath string, item *yaml.Node, entries map[string]kvNode) error {
	var missing []string
	for _, req := range []string{"id", "action"} {
		if kv, ok := entries[req]; !ok || kv.valNode == nil || kv.valNode.Tag == "!!null" {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return i18n.E(i18n.KeyCLIPlaybookMissingFieldsAt,
			i18n.Int("line", item.Line), i18n.Int("col", item.Column),
			i18n.BoundStr("path", stepPath), i18n.BoundStr("fields", strings.Join(missing, ", ")),
		)
	}
	return nil
}

type actionVariantSpec struct {
	required []string
	allowed  []string
}

func variantSpecFor(kind string) (actionVariantSpec, bool) {
	switch kind {
	case "shell":
		return actionVariantSpec{
			required: []string{"command"},
			allowed:  []string{"kind", "command", "profile", "work_dir", "env", "timeout", "privilege"},
		}, true
	case "script":
		return actionVariantSpec{
			required: []string{"source"},
			allowed:  []string{"kind", "source", "symlink_policy", "args", "profile", "work_dir", "env", "timeout", "privilege"},
		}, true
	case "copy":
		return actionVariantSpec{
			required: []string{"source", "dest"},
			allowed:  []string{"kind", "source", "dest", "symlink_policy", "mode", "overwrite", "atomic"},
		}, true
	case "template":
		return actionVariantSpec{
			required: []string{"source", "dest"},
			allowed:  []string{"kind", "source", "dest", "symlink_policy", "vars", "mode", "overwrite", "atomic"},
		}, true
	case "ensure":
		return actionVariantSpec{
			required: []string{"check", "action"},
			allowed:  []string{"kind", "check", "action", "max_retries"},
		}, true
	default:
		return actionVariantSpec{}, false
	}
}

func validateActionNode(path string, v *yaml.Node, depth int, checkOnly bool) error {
	if v.Kind != yaml.MappingNode {
		return i18n.E(i18n.KeyCLIPlaybookExpectedObject,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", path), i18n.BoundStr("example", `{kind: shell, command: "..."}`),
			i18n.BoundStr("got", describeNodeValue(v)),
		)
	}
	keys, entries := mappingEntries(v)
	kind, spec, err := parseActionKindSpec(path, v, entries, depth, checkOnly)
	if err != nil {
		return err
	}
	return validateActionFields(path, v, kind, spec, keys, entries, depth)
}

func parseActionKindSpec(path string, v *yaml.Node, entries map[string]kvNode, depth int, checkOnly bool) (string, actionVariantSpec, error) {
	allowedKinds := strings.Join(playbook.AllowedStepActionKinds(), ", ")
	kindKV, hasKind := entries["kind"]
	if !hasKind || kindKV.valNode == nil || kindKV.valNode.Tag == "!!null" {
		return "", actionVariantSpec{}, i18n.E(i18n.KeyCLIPlaybookMissingFieldsAt,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", path), i18n.BoundStr("fields", "kind ("+allowedKinds+")"),
		)
	}
	kv := kindKV.valNode
	if kv.Kind != yaml.ScalarNode || kv.Tag != "!!str" {
		return "", actionVariantSpec{}, i18n.E(i18n.KeyCLIPlaybookInvalidEnum,
			i18n.Int("line", kv.Line), i18n.Int("col", kv.Column),
			i18n.BoundStr("path", path+".kind"), i18n.BoundStr("value", describeNodeValue(kv)), i18n.BoundStr("allowed", allowedKinds),
		)
	}
	kind := strings.ToLower(strings.TrimSpace(kv.Value))
	spec, ok := variantSpecFor(kind)
	if !ok {
		return "", actionVariantSpec{}, i18n.E(i18n.KeyCLIPlaybookInvalidEnum,
			i18n.Int("line", kv.Line), i18n.Int("col", kv.Column),
			i18n.BoundStr("path", path+".kind"), i18n.BoundStr("value", fmt.Sprintf("%q", kv.Value)), i18n.BoundStr("allowed", allowedKinds),
		)
	}
	if kind == "ensure" && depth > 0 {
		return "", actionVariantSpec{}, i18n.E(i18n.KeyCLIPlaybookNestedEnsure, i18n.Int("line", kv.Line), i18n.Int("col", kv.Column), i18n.BoundStr("path", path))
	}
	if checkOnly && kind != "shell" && kind != "script" {
		return "", actionVariantSpec{}, i18n.E(i18n.KeyCLIPlaybookEnsureCheckKind,
			i18n.Int("line", kv.Line), i18n.Int("col", kv.Column),
			i18n.BoundStr("path", path+".kind"), i18n.BoundStr("value", fmt.Sprintf("%q", kv.Value)),
		)
	}
	return kind, spec, nil
}

func validateActionFields(path string, v *yaml.Node, kind string, spec actionVariantSpec, keys []string, entries map[string]kvNode, depth int) error {
	if err := checkActionAllowedKeys(path, kind, spec.allowed, keys, entries); err != nil {
		return err
	}
	if err := checkActionRequiredFields(path, v, spec.required, entries); err != nil {
		return err
	}
	if sp, ok := entries["symlink_policy"]; ok {
		if err := validateActionSymlinkPolicy(path, sp.valNode); err != nil {
			return err
		}
	}
	if kind == "ensure" {
		if err := validateActionNode(path+".check", entries["check"].valNode, depth+1, true); err != nil {
			return err
		}
		return validateActionNode(path+".action", entries["action"].valNode, depth+1, false)
	}
	return nil
}

func checkActionAllowedKeys(path, kind string, allowed, keys []string, entries map[string]kvNode) error {
	allowedStr := strings.Join(allowed, ", ")
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			kn := entries[k].keyNode
			return i18n.E(i18n.KeyCLIPlaybookDisallowedField,
				i18n.Int("line", kn.Line), i18n.Int("col", kn.Column),
				i18n.BoundStr("path", path+"."+k), i18n.BoundStr("kind", kind), i18n.BoundStr("allowed", allowedStr),
			)
		}
	}
	return nil
}

func checkActionRequiredFields(path string, v *yaml.Node, required []string, entries map[string]kvNode) error {
	var missing []string
	for _, req := range required {
		e, ok := entries[req]
		if !ok || isEmptyYAMLValue(e.valNode) {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return i18n.E(i18n.KeyCLIPlaybookMissingFieldsAt,
			i18n.Int("line", v.Line), i18n.Int("col", v.Column),
			i18n.BoundStr("path", path), i18n.BoundStr("fields", strings.Join(missing, ", ")),
		)
	}
	return nil
}

func isEmptyYAMLValue(v *yaml.Node) bool {
	return v == nil || v.Tag == "!!null" || (v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) == "")
}

func validateActionSymlinkPolicy(path string, spv *yaml.Node) error {
	allowedSymlinks := symlinkAllowedValues()
	if spv.Kind != yaml.ScalarNode || spv.Tag != "!!str" || !slices.Contains(allowedSymlinks, strings.ToLower(strings.TrimSpace(spv.Value))) {
		return i18n.E(i18n.KeyCLIPlaybookInvalidEnum,
			i18n.Int("line", spv.Line), i18n.Int("col", spv.Column),
			i18n.BoundStr("path", path+".symlink_policy"), i18n.BoundStr("value", describeNodeValue(spv)),
			i18n.BoundStr("allowed", strings.Join(allowedSymlinks, ", ")),
		)
	}
	return nil
}

func describeNodeValue(n *yaml.Node) string {
	if n == nil || n.Tag == "!!null" {
		return "null"
	}
	switch n.Kind {
	case yaml.MappingNode:
		return "object"
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return "empty list []"
		}
		return "list"
	case yaml.ScalarNode:
		if n.Tag == "!!str" {
			return fmt.Sprintf("%q", n.Value)
		}
		return n.Value
	default:
		return "invalid"
	}
}
