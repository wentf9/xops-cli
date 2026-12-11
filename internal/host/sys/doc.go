// Package sys 提供本机时钟、熵源、环境、进程、终端与后台守护派生的系统出站适配器。
package sys

import "github.com/wentf9/xops-cli/internal/i18n"

var (
	ErrOrphanedProcessGroup = i18n.Sentinel(i18n.KeyHostSysOrphanedProcessGroup)
	errInputCanceled        = i18n.Sentinel(i18n.KeyHostSysInputCanceled)
)
