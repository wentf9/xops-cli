package apply

import (
	"context"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

//xops:syncclosure
//xops:borrowed
type PassphraseUseFunc func(box *secret.SecretBox) error

//xops:syncclosure
type PassphraseProvider func(ctx context.Context, storeName string, use PassphraseUseFunc) error

type TargetVaultOpenRequest struct {
	StoreName string
	Store     yamlcodec.VaultStoreDTO
	TargetDir pathalg.LocalDir
	HomeDir   pathalg.LocalDir
	ScopedFS  ports.ScopedRootFS
	Entropy   ports.Entropy
	Clock     ports.Clock
	Env       ports.EnvPort
	Process   ports.ProcessPort
	ForWrite  bool
}

type TargetVaultHandle struct {
	Vault   ports.SecretVault
	Control ports.VaultControlPort
	Close   func() error
}

type TargetVaultOpener func(ctx context.Context, req TargetVaultOpenRequest) (TargetVaultHandle, error)

type ApplyPhase string

const (
	ApplyPhasePhase1  ApplyPhase = "phase1"
	ApplyPhasePhase2  ApplyPhase = "phase2"
	ApplyPhaseDryLoad ApplyPhase = "dry_load"
)

type ApplyDiagnostic struct {
	Phase    ApplyPhase      `json:"phase"`
	Code     string          `json:"code"`
	Store    string          `json:"store,omitzero"`
	Item     string          `json:"item,omitzero"`
	OSStatus int32           `json:"os_status,omitzero"`
	Message  domi18n.Message `json:"message"`
}

type ApplyRequest struct {
	Plan           transform.ConfigMigrationPlan
	LegacyConfig   legacyschema.LegacyConfig
	SourceDir      pathalg.LocalDir
	TargetDir      pathalg.LocalDir
	HomeDir        pathalg.LocalDir
	ScopedFS       ports.ScopedRootFS
	Entropy        ports.Entropy
	Clock          ports.Clock
	Env            ports.EnvPort
	Process        ports.ProcessPort
	Overwrite      bool
	IncludeExpired bool
	CopyKnownHosts bool

	LegacyKeychainReader     legacyvault.LegacyKeychainReader
	MacOSProber              legacyvault.MacOSLegacySlotProber
	TargetVaultOpener        TargetVaultOpener
	LegacyPassphraseProvider PassphraseProvider
	TargetPassphraseProvider PassphraseProvider
	OnProgress               func(phase ApplyPhase, detail string)
}

type ApplyResult struct {
	ConfigPath              string                          `json:"config_path"`
	VaultKeyPath            string                          `json:"vault_key_path,omitzero"`
	VaultKeyPaths           []string                        `json:"vault_key_paths,omitzero"`
	KnownHostsCopied        bool                            `json:"known_hosts_copied"`
	MigratedSecrets         int                             `json:"migrated_secrets"`
	VerifiedSameSlotSecrets int                             `json:"verified_same_slot_secrets"`
	SkippedExpired          []legacyvault.LegacySkippedItem `json:"skipped_expired,omitzero"`
	Diagnostics             []ApplyDiagnostic               `json:"diagnostics,omitzero"`
	DryLoadPassed           bool                            `json:"dry_load_passed"`
	DryLoadNodes            int                             `json:"dry_load_nodes"`
	DryLoadSecretsChecked   int                             `json:"dry_load_secrets_checked"`
}

type PlaybookApplyRequest struct {
	Plan       transform.PlaybookMigrationPlan
	OutputDir  pathalg.LocalDir
	OutputFile pathalg.LocalRootedDest
	ScopedFS   ports.ScopedRootFS
	Overwrite  bool
}

type PlaybookApplyResult struct {
	OutputPath string `json:"output_path"`
	PlaybookID string `json:"playbook_id"`
	StepCount  int    `json:"step_count"`
	Verified   bool   `json:"verified"`
}

func notifyProgress(fn func(phase ApplyPhase, detail string), phase ApplyPhase, detail string) {
	if fn != nil {
		fn(phase, detail)
	}
}

func isOfflineStoreKind(kind string) bool {
	return strings.EqualFold(strings.TrimSpace(kind), "offline_aead")
}

func isKeyFileUnlock(unlock string) bool {
	return strings.EqualFold(strings.TrimSpace(unlock), "key_file")
}

func optionalDurationStd(d *algebraic.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.Std()
}

func phase1StoreErr(storeName, itemName string, cause error) error {
	return i18n.WrapS(ErrPhase1Failed, cause, i18n.KeyMigrateApplyPhase1Failed, i18n.BoundStr("store", storeName), i18n.BoundStr("item", itemName))
}

func phase1KeyFileErr(storeName, keyPath string, cause error) error {
	return phase1StoreErr(storeName, DefaultVaultKeyFileName, i18n.Wrap(cause, i18n.KeyMigrateApplyKeyFileGenFailed, i18n.BoundStr("path", keyPath)))
}
