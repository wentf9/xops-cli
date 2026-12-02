// Package yamlcodec 实现 XOps v2 YAML vNext（version: 2）强判别式配置文档的纯内存编解码与不变量校验
// （ADR-006 / RFC §3.6 & §4.2）。
//
// 核心不变量：
//   - 仅接受 schema version: 2（100% 零 v1 迁移、读取或兼容垫片代码），严格开启 KnownFields(true)，
//     拒绝尾随多文档、重复键、未知字段、算法算子/路径状态伪装与零值非法字段；
//   - 所有持久化时长字段强制使用 core/domain/algebraic.Duration（零裸 time.Duration）；
//   - 跨段共享的无状态 DTO 转换、文本/端点/时长校验及选项层解码辅助下沉至无环内部叶包 internal/ymlval；
//   - 100% 纯内存编解码，零文件/网络 I/O、零裸 go、零 init()、零可变包级 var、零 nolint 抑制指令。
package yamlcodec

import "github.com/wentf9/xops-cli/internal/i18n"

// SchemaVersionV2 是 XOps v2 YAML vNext 唯一接受的配置版本号（100% 零 v1 兼容）。
const SchemaVersionV2 = 2

// ErrUnsupportedSchemaVersion 表示配置文件缺失 version 字段或版本不是唯一合法的 version: 2。
var ErrUnsupportedSchemaVersion = i18n.Sentinel(i18n.KeyHostYAMLUnsupportedSchema)
