// Package cli 实现 XOps v2 的极薄 CLI 入站调度器与各命令族统一分发入口。
package cli

import (
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

var _ SessionRunner = (*engine.SessionFacade)(nil)

var (
	ErrInvalidConfig     = clikit.ErrInvalidConfig
	ErrAppNotInitialized = clikit.ErrAppNotInitialized
	ErrUsage             = clikit.ErrUsage
	ErrNotConfigured     = clikit.ErrNotConfigured
	ErrUnsupportedRunner = clikit.ErrUnsupportedRunner
)
