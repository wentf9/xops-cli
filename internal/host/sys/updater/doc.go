// Package updater 提供 CLI 安装渠道识别、安全发布校验与跨平台原子自升级引擎。
package updater

import "github.com/wentf9/xops-cli/internal/i18n"

var (
	ErrManagedByPackageManager  = i18n.Sentinel(i18n.KeyHostUpdaterManagedByPM)
	ErrDevBuildGuard            = i18n.Sentinel(i18n.KeyHostUpdaterDevBuildGuard)
	ErrInvalidRelease           = i18n.Sentinel(i18n.KeyHostUpdaterInvalidRelease)
	ErrChecksumMismatch         = i18n.Sentinel(i18n.KeyHostUpdaterChecksumMismatch)
	ErrUnsafeArchive            = i18n.Sentinel(i18n.KeyHostUpdaterUnsafeArchive)
	ErrBinaryVerificationFailed = i18n.Sentinel(i18n.KeyHostUpdaterBinaryVerifyFailed)
	ErrUpgradeInProgress        = i18n.Sentinel(i18n.KeyHostUpdaterUpgradeInProgress)
	ErrUnsupportedPlatform      = i18n.Sentinel(i18n.KeyHostUpdaterUnsupportedPlatform)
)
