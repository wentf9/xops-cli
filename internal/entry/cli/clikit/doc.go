// Package clikit 提供 CLI 各命令族共享的底座（退出码、引擎领域槽位与泛型能力提取、作用域运行时与规范 JSON 输出）。
package clikit

import (
	"context"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	ExitOK      = 0
	ExitGeneral = 1
	ExitUsage   = 2
	// ExitSSHError 对齐 OpenSSH ssh(1) 约定（255），表示 SSH 建连、认证或启动前故障。
	ExitSSHError   = 255
	ExitSignalBase = 128
)

var (
	ErrInvalidConfig     = i18n.Sentinel(i18n.KeyCLIInvalidConfig)
	ErrAppNotInitialized = i18n.Sentinel(i18n.KeyCLIAppNotInitialized)
	ErrUsage             = cliflag.ErrUsage
	ErrNotConfigured     = i18n.Sentinel(i18n.KeyCLINotConfigured)
	ErrUnsupportedRunner = i18n.Sentinel(i18n.KeyCLIUnsupportedRunner)
)

type OperationStreamClient interface {
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
}

var _ OperationStreamClient = (*engine.Engine)(nil)
