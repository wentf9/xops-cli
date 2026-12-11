// Package mcpcmd 提供 MCP stdio 与 Streamable HTTP 服务的启动校验、启动期对账与监督生命周期入口。
package mcpcmd

import "github.com/wentf9/xops-cli/internal/i18n"

var (
	ErrNilContext       = i18n.Sentinel(i18n.KeyMCPNilContext)
	ErrInvalidConfig    = i18n.Sentinel(i18n.KeyMCPInvalidConfig)
	ErrInvalidTransport = i18n.Sentinel(i18n.KeyMCPInvalidTransport)
)
