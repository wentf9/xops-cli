package legacyschema

import "github.com/wentf9/xops-cli/internal/i18n"

// 旧版基线配置文件及 Schema v1 遗留文件常量（核验自 feat/openssh-compatibility:cmd/utils/constant.go）。
const (
	// LegacyConfigFileName 为旧版 XOps 主配置文件名。
	LegacyConfigFileName = "xops_config.yaml"
	// LegacySchemaV1KeyFile 为旧版 Schema v1 整文件加密密钥文件名。
	LegacySchemaV1KeyFile = "secret.key"
	// LegacySchemaV1PasswordsFile 为旧版 Schema v1 密码本文件名。
	LegacySchemaV1PasswordsFile = "xops_passwords.json"
	// LegacySchemaVersionV2 为本迁移器唯一接受的旧版配置 Schema 版本号。
	LegacySchemaVersionV2 = 2
)

// 本包导出的不可变错误哨兵，全部通过根模块 i18n.Sentinel 声明（零 CoreKeys 变更）。
var (
	// ErrLegacySchemaV1Unsupported 表示检测到不支持直迁的旧版 Schema v1 配置或遗留文件，
	// 须先经旧版 xops 升级至旧版 Schema v2 后再运行 xops-migrate。
	ErrLegacySchemaV1Unsupported = i18n.Sentinel(i18n.KeyMigrateSchemaV1Unsupported)
	// ErrUnsupportedSchemaVersion 表示配置文件声明了非法的或未知的 schema_version。
	ErrUnsupportedSchemaVersion = i18n.Sentinel(i18n.KeyMigrateSchemaUnsupportedVersion)
	// ErrInvalidLegacyConfig 表示旧版 xops_config.yaml 结构、字段或语义非法。
	ErrInvalidLegacyConfig = i18n.Sentinel(i18n.KeyMigrateSchemaInvalidConfig)
	// ErrInvalidLegacyPlaybook 表示旧版 Playbook YAML 结构、字段或语义非法。
	ErrInvalidLegacyPlaybook = i18n.Sentinel(i18n.KeyMigrateSchemaInvalidPlaybook)
)
