package legacyschema

import "github.com/wentf9/xops-cli/internal/i18n"

const (
	LegacyConfigFileName        = "xops_config.yaml"
	LegacySchemaV1KeyFile       = "secret.key"
	LegacySchemaV1PasswordsFile = "xops_passwords.json"
	LegacySchemaVersionV2       = 2
)

var (
	ErrLegacySchemaV1Unsupported = i18n.Sentinel(i18n.KeyMigrateSchemaV1Unsupported)
	ErrUnsupportedSchemaVersion  = i18n.Sentinel(i18n.KeyMigrateSchemaUnsupportedVersion)
	ErrInvalidLegacyConfig       = i18n.Sentinel(i18n.KeyMigrateSchemaInvalidConfig)
	ErrInvalidLegacyPlaybook     = i18n.Sentinel(i18n.KeyMigrateSchemaInvalidPlaybook)
)
