// Package transform 提供旧版配置与 Playbook 到 XOps v2 的纯函数无副作用转换与不兼容诊断引擎。
package transform

import "github.com/wentf9/xops-cli/internal/i18n"

var (
	ErrTransformFailed = i18n.Sentinel(i18n.KeyMigrateTransformFailed)
)
