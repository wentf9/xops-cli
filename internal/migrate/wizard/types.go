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

type Prompter interface {
	IsInteractive() bool
	Confirm(ctx context.Context, prompt string, defaultYes bool) (bool, error)
	Choose(ctx context.Context, prompt string, options []string) (int, error)
	InputLine(ctx context.Context, prompt string) (string, error)
}

type LegacyEnvNotice struct {
	EnvVar         string          `json:"env_var"`
	RecommendedEnv string          `json:"recommended_env"`
	Message        domi18n.Message `json:"-"`
}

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

type ConfigWizardOutcome struct {
	Plan         transform.ConfigMigrationPlan
	FinalOptions transform.ConfigTransformOptions
	EnvNotices   []LegacyEnvNotice
}

type PlaybookWizardRequest struct {
	Legacy      legacyschema.LegacyPlaybook
	BaseOptions transform.PlaybookTransformOptions
	Interactive bool
	Prompter    Prompter
	Out         io.Writer
	Localizer   *i18n.Localizer
	JSONOutput  bool
}

type PlaybookWizardOutcome struct {
	Plan         transform.PlaybookMigrationPlan
	FinalOptions transform.PlaybookTransformOptions
}

type ApplySummaryView struct {
	ConfigPath          string `json:"config_path"`
	VaultKeyPath        string `json:"vault_key_path,omitzero"`
	KnownHostsPath      string `json:"known_hosts_path,omitzero"`
	SecretsMigrated     int    `json:"secrets_migrated"`
	SecretsSkipped      int    `json:"secrets_skipped"`
	SecretsVerifiedOnly int    `json:"secrets_verified_only,omitzero"`
	DryLoadPassed       bool   `json:"dry_load_passed"`
}

type FindingJSON struct {
	Severity  transform.Severity         `json:"severity"`
	Category  transform.IncompatCategory `json:"category"`
	Path      string                     `json:"path,omitzero"`
	ErrorCode string                     `json:"error_code"`
	Message   string                     `json:"message"`
}

type LegacyEnvNoticeJSON struct {
	EnvVar         string `json:"env_var"`
	RecommendedEnv string `json:"recommended_env"`
	ErrorCode      string `json:"error_code"`
	Message        string `json:"message"`
}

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
