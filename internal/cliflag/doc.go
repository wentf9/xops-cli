// Package cliflag 提供声明式命令行参数词法、解析与预扫描内核。
package cliflag

import "github.com/wentf9/xops-cli/internal/i18n"

var ErrUsage = i18n.Sentinel(i18n.KeyCLIUsage)
