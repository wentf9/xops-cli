// Package muxdaemon 提供 ControlMaster / ControlPersist 与后台脱离转发守护进程的握手、监督及逆序清理入口。
package muxdaemon

import "github.com/wentf9/xops-cli/internal/i18n"

var (
	ErrNilContext      = i18n.Sentinel(i18n.KeyMuxDaemonNilContext)
	ErrInvalidConfig   = i18n.Sentinel(i18n.KeyMuxDaemonInvalidConfig)
	ErrHandshakeFailed = i18n.Sentinel(i18n.KeyMuxDaemonHandshakeFailed)
	ErrDetachFailed    = i18n.Sentinel(i18n.KeyMuxDaemonDetachFailed)
)
