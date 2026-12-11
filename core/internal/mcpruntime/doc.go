// Package mcpruntime 实现 MCP（Model Context Protocol）协议运行时与 stdio/HTTP 双传输引擎。
package mcpruntime

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	ErrInvalidConfig          = errors.New("mcpruntime: invalid ServerConfig")
	ErrServerNotInitialized   = errors.New("mcpruntime: MCP server is not initialized")
	ErrServerClosed           = errors.New("mcpruntime: MCP server is closed")
	ErrNonLoopbackAddress     = domi18n.Sentinel(domi18n.KeyMCPNonLoopback)
	ErrMessageTooLarge        = errors.New("mcpruntime: inbound MCP message exceeds maximum byte limit")
	ErrStartupReconcileFailed = errors.New("mcpruntime: startup crash audit reconciliation failed")
	ErrStartupRecoveryFailed  = errors.New("mcpruntime: startup transfer journal recovery failed")
	ErrSessionEvicted         = errors.New("Mcp-Session-Id session does not exist or is closed")
)
