package wizard

import (
	"bytes"
	jsonv2 "encoding/json/v2"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"go.yaml.in/yaml/v3"
)

// EncodeAndVerifyPlaybookYAML 将零阻断的 PlaybookMigrationPlan 编码为规范 v2 YAML 字节流，
// 并执行与 apply.ApplyPlaybook / cmdops.DecodePlaybookDocument 同源的严格回读复验
// （YAML AST 禁别名禁重键 -> Deterministic JSON/v2 -> playbook.Playbook 判别式解码与 VersionV2 校验），
// 供 CLI 在输出至 stdout（缺省 --output 或 -o -）时复用完整 AST 安全护栏。
func EncodeAndVerifyPlaybookYAML(plan transform.PlaybookMigrationPlan) ([]byte, playbook.Playbook, error) {
	var zero playbook.Playbook
	if plan.Report.HasBlocking() {
		return nil, zero, plan.Report.BlockingError()
	}
	encoded, err := plan.EncodePlaybookYAML()
	if err != nil {
		return nil, zero, err
	}
	pb, err := VerifyPlaybookV2YAML(encoded)
	if err != nil {
		return nil, zero, err
	}
	return encoded, pb, nil
}

// VerifyPlaybookV2YAML 对编码后的 v2 Playbook YAML 执行严格回读解码与 VersionV2 领域不变量校验。
func VerifyPlaybookV2YAML(raw []byte) (playbook.Playbook, error) {
	var zero playbook.Playbook
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return zero, i18n.E(i18n.KeyCLIPlaybookEmpty)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(trimmed, &doc); err != nil {
		return zero, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
	}
	val, err := verifyYAMLNodeToJSONValue(&doc)
	if err != nil {
		return zero, err
	}
	jsonBytes, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		return zero, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
	}
	var pb playbook.Playbook
	if err := jsonv2.Unmarshal(jsonBytes, &pb); err != nil {
		return zero, err
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 {
		return zero, i18n.E(i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", int(pb.Version())))
	}
	return pb, nil
}

func verifyYAMLNodeToJSONValue(n *yaml.Node) (any, error) {
	if n == nil {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		return verifyYAMLNodeToJSONValue(n.Content[0])
	case yaml.AliasNode:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLNoAlias)
	case yaml.MappingNode:
		return verifyYAMLMappingToMap(n)
	case yaml.SequenceNode:
		return verifyYAMLSeqToSlice(n)
	case yaml.ScalarNode:
		if n.Tag == "!!timestamp" {
			return n.Value, nil
		}
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
		}
		return v, nil
	default:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
}

func verifyYAMLSeqToSlice(n *yaml.Node) ([]any, error) {
	out := make([]any, 0, len(n.Content))
	for _, item := range n.Content {
		v, err := verifyYAMLNodeToJSONValue(item)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func verifyYAMLMappingToMap(n *yaml.Node) (map[string]any, error) {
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
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLDupKey, i18n.BoundStr("key", key))
		}
		val, err := verifyYAMLNodeToJSONValue(vNode)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}
