// Package yamlcodec 实现 YAML v2 配置文档的纯内存编解码与结构不变量校验。
package yamlcodec

import "github.com/wentf9/xops-cli/internal/i18n"

const SchemaVersionV2 = 2

var ErrUnsupportedSchemaVersion = i18n.Sentinel(i18n.KeyHostYAMLUnsupportedSchema)
