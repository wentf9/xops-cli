package legacyschema

import "go.yaml.in/yaml/v3"

// DecodeLegacy 位于唯一允许解码旧版 v1 YAML 的 legacyschema 包。
func DecodeLegacy() yaml.Node { return yaml.Node{} }
