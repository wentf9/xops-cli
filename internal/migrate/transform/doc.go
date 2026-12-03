// Package transform 提供 XOps v2 独立迁移工具的纯函数无副作用转换引擎（ADR-018 / LayerMigrate）：
//   - 将旧版 Schema v2（legacyschema.LegacyConfig）确定性转换为符合 yamlcodec.ConfigDocument 与
//     inventory.NewGraph 全量不变量的 XOps v2 配置规划（ConfigMigrationPlan）；
//   - 将旧版 Playbook（legacyschema.LegacyPlaybook）确定性转换为符合 core/domain/playbook v2
//     判别式 AST 与 cmdops.DecodePlaybookDocument 契约的 Playbook 迁移规划（PlaybookMigrationPlan）；
//   - 全量覆盖设计规范 §5.3 的 7 类残余不兼容项分类、CI fail-closed 阻断与分项同意重跑机制、
//     确定性 ASCII 标识符与 secret.Ref 重映射级联、INV-F1 免口令 .pub 与委派解密指纹补算、
//     6 态 SudoMode 与 52 支持 + 5 忽略 OpenSSH 选项映射，以及 Playbook 静态模板与提权防损扫描。
//
// 安全与依赖边界：
//   - 严守 LayerMigrate 静态护栏：外部库仅依赖 go.yaml.in/yaml/v3 与 golang.org/x/crypto/ssh；
//   - 100% 零写副作用、零 SecretBox.Use 明文消费、零 os/exec、零告警抑制指令、零 CoreKeys 变更。
package transform

import "github.com/wentf9/xops-cli/internal/i18n"

// 本包导出的不可变哨兵错误（通过根模块 internal/i18n 声明，零 CoreKeys 变更）。
var (
	// ErrTransformFailed 表示旧版配置或 Playbook 转换因硬性结构违例、上下文取消或非法覆盖映射而失败。
	ErrTransformFailed = i18n.Sentinel(i18n.KeyMigrateTransformFailed)
)
