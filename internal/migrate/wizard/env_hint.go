package wizard

import (
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const RecommendedHomeEnvVar = "XOPS_HOME"

func legacyEnvVarNames() []string {
	return []string{
		"XOPS_CONFIG_DIR",
		"XOPS_CONFIG_PATH",
		"XOPS_CREDENTIAL_DIR",
		"XOPS_KEY_PATH",
		"XOPS_JOURNAL_DIR",
	}
}

func DetectLegacyEnvVars(env ports.EnvPort) []LegacyEnvNotice {
	if env == nil {
		return nil
	}
	var notices []LegacyEnvNotice
	for _, name := range legacyEnvVarNames() {
		val, ok := env.LookupEnv(name)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		notices = append(notices, LegacyEnvNotice{
			EnvVar:         name,
			RecommendedEnv: RecommendedHomeEnvVar,
			Message: i18n.NewMessage(
				i18n.KeyMigrateWizardLegacyEnvHint,
				i18n.BoundStr("env", name),
			),
		})
	}
	return notices
}
