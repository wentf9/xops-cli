package wizard

import (
	"context"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

// Prompter 定义迁移交互向导的极薄终端 I/O 接口，
// 同时适配真实 TTY 交互（经 NewLinePrompter 注入）与无副作用表驱动单测桩。
type Prompter interface {
	// IsInteractive 报告底层终端输入/输出是否具备交互能力。
	IsInteractive() bool
	// Confirm 输出提示并读取 yes/no 确认；空输入回退 defaultYes。
	Confirm(ctx context.Context, prompt string, defaultYes bool) (bool, error)
	// Choose 展示候选项列表并读取用户选择，返回 0-based 索引。
	Choose(ctx context.Context, prompt string, options []string) (int, error)
	// InputLine 输出提示并读取单行用户输入（去除尾随 CR/LF）。
	InputLine(ctx context.Context, prompt string) (string, error)
}

// LegacyEnvNotice 描述通过 ports.EnvPort 检测到的旧版环境变量及切换至 XOPS_HOME 的迁移指引。
type LegacyEnvNotice struct {
	EnvVar         string          `json:"env_var"`
	RecommendedEnv string          `json:"recommended_env"`
	Message        domi18n.Message `json:"-"`
}

// ConfigWizardRequest 封装配置迁移 TTY 交互向导与非交互/CI 分层决策器所需的全部显式入参。
type ConfigWizardRequest struct {
	Legacy      legacyschema.LegacyConfig
	BaseOptions transform.ConfigTransformOptions
	Interactive bool
	Prompter    Prompter
	Out         io.Writer
	Localizer   *i18n.Localizer
	JSONOutput  bool
	Env         ports.EnvPort
}

// ConfigWizardOutcome 封装配置迁移决策输出；即使因阻断返回错误，仍完整携带 Plan、FinalOptions 与旧环境变量提示，
// 供上层 CLI 渲染双语阻断明细或确定性 --json 报告。
type ConfigWizardOutcome struct {
	Plan         transform.ConfigMigrationPlan
	FinalOptions transform.ConfigTransformOptions
	EnvNotices   []LegacyEnvNotice
}

// PlaybookWizardRequest 封装 Playbook 迁移向导与非交互/CI 分层决策器所需的全部显式入参。
type PlaybookWizardRequest struct {
	Legacy      legacyschema.LegacyPlaybook
	BaseOptions transform.PlaybookTransformOptions
	Interactive bool
	Prompter    Prompter
	Out         io.Writer
	Localizer   *i18n.Localizer
	JSONOutput  bool
}

// PlaybookWizardOutcome 封装 Playbook 迁移决策输出；即使阻断仍携带完整 Plan 与 FinalOptions 供渲染改写清单。
type PlaybookWizardOutcome struct {
	Plan         transform.PlaybookMigrationPlan
	FinalOptions transform.PlaybookTransformOptions
}

// ApplySummaryView 封装两阶段原子落盘执行后透传给双语文本与 JSON 报告引擎的非敏感结果摘要（零明文）。
type ApplySummaryView struct {
	ConfigPath          string `json:"config_path"`
	VaultKeyPath        string `json:"vault_key_path,omitzero"`
	KnownHostsPath      string `json:"known_hosts_path,omitzero"`
	SecretsMigrated     int    `json:"secrets_migrated"`
	SecretsSkipped      int    `json:"secrets_skipped"`
	SecretsVerifiedOnly int    `json:"secrets_verified_only,omitzero"`
	DryLoadPassed       bool   `json:"dry_load_passed"`
}

// FindingJSON 是单条迁移诊断条目的确定性 JSON/v2 规范英文视图（零明文、零裸 time.Duration）。
type FindingJSON struct {
	Severity  transform.Severity         `json:"severity"`
	Category  transform.IncompatCategory `json:"category"`
	Path      string                     `json:"path,omitzero"`
	ErrorCode string                     `json:"error_code"`
	Message   string                     `json:"message"`
}

// LegacyEnvNoticeJSON 是旧版环境变量提示的确定性 JSON/v2 规范英文视图。
type LegacyEnvNoticeJSON struct {
	EnvVar         string `json:"env_var"`
	RecommendedEnv string `json:"recommended_env"`
	ErrorCode      string `json:"error_code"`
	Message        string `json:"message"`
}

// ConfigReportJSON 是配置迁移（plan/apply）的确定性 JSON/v2 结构化报告（规范英文、零明文）。
type ConfigReportJSON struct {
	Mode                  string                    `json:"mode"`
	OK                    bool                      `json:"ok"`
	ErrorCode             string                    `json:"error_code,omitzero"`
	HasBlocking           bool                      `json:"has_blocking"`
	BlockingCount         int                       `json:"blocking_count"`
	WarningCount          int                       `json:"warning_count"`
	InfoCount             int                       `json:"info_count"`
	HostsCount            int                       `json:"hosts_count"`
	IdentitiesCount       int                       `json:"identities_count"`
	NodesCount            int                       `json:"nodes_count"`
	SecretMigrationsCount int                       `json:"secret_migrations_count"`
	Findings              []FindingJSON             `json:"findings,omitzero"`
	Remaps                []transform.IDRemapRecord `json:"remaps,omitzero"`
	LegacyEnvNotices      []LegacyEnvNoticeJSON     `json:"legacy_env_notices,omitzero"`
	ApplySummary          *ApplySummaryView         `json:"apply_summary,omitzero"`
}

// PlaybookReportJSON 是 Playbook 迁移的确定性 JSON/v2 结构化报告（规范英文、零明文）。
type PlaybookReportJSON struct {
	OK            bool                      `json:"ok"`
	ErrorCode     string                    `json:"error_code,omitzero"`
	HasBlocking   bool                      `json:"has_blocking"`
	BlockingCount int                       `json:"blocking_count"`
	WarningCount  int                       `json:"warning_count"`
	InfoCount     int                       `json:"info_count"`
	StepsCount    int                       `json:"steps_count"`
	Findings      []FindingJSON             `json:"findings,omitzero"`
	Remaps        []transform.IDRemapRecord `json:"remaps,omitzero"`
}
