package wizard

import (
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RecommendedHomeEnvVar 是 XOps v2 统一状态目录环境变量名称。
const RecommendedHomeEnvVar = "XOPS_HOME"

// legacyEnvVarNames 按确定性顺序返回旧版 XOps 遗留环境变量列表（避免可变包级切片，遵守 noimplicit）。
func legacyEnvVarNames() []string {
	return []string{
		"XOPS_CONFIG_DIR",
		"XOPS_CONFIG_PATH",
		"XOPS_CREDENTIAL_DIR",
		"XOPS_KEY_PATH",
		"XOPS_JOURNAL_DIR",
	}
}

// DetectLegacyEnvVars 通过显式注入的 ports.EnvPort 检查旧版遗留环境变量（零直接调用 os.Getenv），
// 按确定性顺序返回结构化迁移指引（均推荐切换至 XOPS_HOME，并附带 KeyMigrateWizardLegacyEnvHint 延迟本地化消息）。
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
