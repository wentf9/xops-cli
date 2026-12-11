// Package apply 实现迁移工具的两阶段原子落盘、失败回滚与同源引擎级 Dry-Load 自检。
package apply

import (
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	TargetConfigFileName      = "config.yaml"
	KnownHostsFileName        = "known_hosts"
	DefaultVaultDirName       = "vault"
	DefaultVaultKeyFileName   = "vault.key"
	DefaultLegacyVaultDirName = "credentials"
	VaultKeyBytes             = offline.KeyFileBytes

	DiagCodeExternalHelperProbeSkipped = "migrate.apply.external_helper_probe_skipped"
	DiagCodePrivateKeyMissing          = "migrate.apply.private_key_missing"

	MaxConfigReadBytes     int64 = 16 << 20
	MaxKnownHostsReadBytes int64 = 16 << 20
	MaxPlaybookReadBytes   int64 = 16 << 20
)

var (
	ErrApplyFailed    = i18n.Sentinel(i18n.KeyMigrateApplyFailed)
	ErrTargetExists   = i18n.Sentinel(i18n.KeyMigrateApplyTargetExists)
	ErrPhase1Failed   = i18n.Sentinel(i18n.KeyMigrateApplyPhase1Failed)
	ErrVerifyMismatch = i18n.Sentinel(i18n.KeyMigrateApplyVerifyMismatch)
	ErrPhase2Failed   = i18n.Sentinel(i18n.KeyMigrateApplyPhase2Failed)
	ErrDryLoadFailed  = i18n.Sentinel(i18n.KeyMigrateApplyDryLoadFailed)
)
