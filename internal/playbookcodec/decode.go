// Package playbookcodec 提供 Playbook YAML/JSON 文档的规范解码与行列定位预校验。
package playbookcodec

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type yamlLoc struct {
	line int
	col  int
}

type sourceMap map[string]yamlLoc

func DecodeDocument(raw []byte) (pb playbook.Playbook, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return pb, i18n.E(i18n.KeyCLIPlaybookEmpty)
	}
	if trimmed[0] == '[' {
		return pb, i18n.E(i18n.KeyCLIPlaybookMustBeObject)
	}
	var doc yaml.Node
	if yErr := yaml.Unmarshal(trimmed, &doc); yErr != nil {
		return pb, i18n.Wrap(yErr, i18n.KeyCLIPlaybookYAMLFailed)
	}
	rootNode, err := unwrapDocumentRoot(&doc)
	if err != nil {
		return pb, err
	}
	locs := make(sourceMap)
	val, err := yamlNodeToJSONWithLocs(rootNode, "", locs)
	if err != nil {
		return pb, err
	}
	if err := prevalidatePlaybookNode(rootNode); err != nil {
		return pb, err
	}
	jsonBytes, mErr := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if mErr != nil {
		return pb, i18n.Wrap(mErr, i18n.KeyCLIPlaybookYAMLFailed)
	}
	var decoded playbook.Playbook
	if uErr := jsonv2.Unmarshal(jsonBytes, &decoded); uErr != nil {
		return pb, translateDecodeError(uErr, locs)
	}
	if !decoded.IsValid() || decoded.Version() != playbook.VersionV2 {
		return pb, i18n.E(i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", int(decoded.Version())))
	}
	return decoded, nil
}

func unwrapDocumentRoot(doc *yaml.Node) (*yaml.Node, error) {
	if doc == nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, i18n.E(i18n.KeyCLIPlaybookMustBeObject)
	}
	return root, nil
}

func yamlNodeToJSONWithLocs(n *yaml.Node, ptr string, locs sourceMap) (any, error) {
	if n == nil {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	if n.Line > 0 {
		locs[ptr] = yamlLoc{line: n.Line, col: n.Column}
	}
	switch n.Kind {
	case yaml.AliasNode:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLNoAliasAt, i18n.Int("line", n.Line), i18n.Int("col", n.Column))
	case yaml.MappingNode:
		return yamlMappingToJSONWithLocs(n, ptr, locs)
	case yaml.SequenceNode:
		return yamlSeqToJSONWithLocs(n, ptr, locs)
	case yaml.ScalarNode:
		return yamlScalarToJSON(n)
	default:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
}

func yamlSeqToJSONWithLocs(n *yaml.Node, ptr string, locs sourceMap) ([]any, error) {
	out := make([]any, 0, len(n.Content))
	for i, item := range n.Content {
		childPtr := ptr + "/" + strconv.Itoa(i)
		v, err := yamlNodeToJSONWithLocs(item, childPtr, locs)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func yamlScalarToJSON(n *yaml.Node) (any, error) {
	if n.Tag == "!!timestamp" {
		return n.Value, nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
	}
	return v, nil
}

func yamlMappingToJSONWithLocs(n *yaml.Node, ptr string, locs sourceMap) (map[string]any, error) {
	if len(n.Content)%2 != 0 {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	out := make(map[string]any, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		kNode, vNode := n.Content[i], n.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		key := kNode.Value
		if _, dup := out[key]; dup {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLDupKeyAt,
				i18n.Int("line", kNode.Line),
				i18n.Int("col", kNode.Column),
				i18n.BoundStr("key", key),
			)
		}
		childPtr := ptr + "/" + escapeJSONPointerToken(key)
		if kNode.Line > 0 {
			locs[childPtr] = yamlLoc{line: kNode.Line, col: kNode.Column}
		}
		val, err := yamlNodeToJSONWithLocs(vNode, childPtr, locs)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}

func escapeJSONPointerToken(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

func translateDecodeError(err error, locs sourceMap) error {
	var semErr *jsonv2.SemanticError
	if errors.As(err, &semErr) {
		return translateSemanticError(semErr, locs)
	}
	var synErr *jsontext.SyntacticError
	if errors.As(err, &synErr) {
		ptr := string(synErr.JSONPointer)
		if loc, ok := lookupBestLoc(ptr, locs); ok {
			return i18n.Wrap(synErr.Err, i18n.KeyCLIPlaybookYAMLAtLine,
				i18n.Int("line", loc.line), i18n.Int("col", loc.col),
				i18n.BoundStr("path", jsonPointerToHumanPath(ptr)),
			)
		}
	}
	return err
}

func translateSemanticError(semErr *jsonv2.SemanticError, locs sourceMap) error {
	ptr := string(semErr.JSONPointer)
	humanPath := jsonPointerToHumanPath(ptr)
	loc, hasLoc := lookupBestLoc(ptr, locs)
	if semErr.Err != nil {
		inner := cleanJSONErrorTail(semErr.Err)
		if hasLoc && humanPath != "" {
			return i18n.Wrap(inner, i18n.KeyCLIPlaybookYAMLAtLine,
				i18n.Int("line", loc.line), i18n.Int("col", loc.col),
				i18n.BoundStr("path", humanPath),
			)
		}
		if humanPath != "" {
			return i18n.Wrap(inner, i18n.KeyCLIPlaybookPathErr, i18n.BoundStr("path", humanPath))
		}
		return inner
	}
	got := semErr.JSONKind.String()
	if got == "" {
		got = "value"
	}
	line, col := 1, 1
	if hasLoc {
		line, col = loc.line, loc.col
	}
	return i18n.E(i18n.KeyCLIPlaybookTypeMismatch,
		i18n.Int("line", line), i18n.Int("col", col),
		i18n.BoundStr("path", humanPath), i18n.BoundStr("got", got),
	)
}

func cleanJSONErrorTail(err error) error {
	var nested *jsonv2.SemanticError
	for errors.As(err, &nested) && nested.Err != nil {
		err = nested.Err
	}
	return err
}

func lookupBestLoc(ptr string, locs sourceMap) (yamlLoc, bool) {
	for cur := ptr; ; {
		if loc, ok := locs[cur]; ok && loc.line > 0 {
			return loc, true
		}
		idx := strings.LastIndexByte(cur, '/')
		if idx < 0 {
			break
		}
		cur = cur[:idx]
	}
	if loc, ok := locs[""]; ok && loc.line > 0 {
		return loc, true
	}
	return yamlLoc{}, false
}

func jsonPointerToHumanPath(ptr string) string {
	trimmed := strings.TrimPrefix(ptr, "/")
	if trimmed == "" {
		return "document"
	}
	parts := strings.Split(trimmed, "/")
	var b strings.Builder
	for i, part := range parts {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		if _, err := strconv.Atoi(part); err == nil {
			b.WriteByte('[')
			b.WriteString(part)
			b.WriteByte(']')
			continue
		}
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(part)
	}
	return b.String()
}
