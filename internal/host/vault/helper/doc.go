// Package helper 实现基于标准输入输出管道的外部凭据助手与隔离 Argon2id 子进程协议。
package helper

import (
	"time"

	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	ProtocolVersion               = 2
	DefaultHelperTimeout          = 15 * time.Second
	MaxHelperResponseBytes uint64 = 64 * 1024
)

var (
	ErrProtocol = i18n.Sentinel(i18n.KeyHostVaultHelperProtocol)
)
