// Package optkit 提供 internal/entry/cli/clikit 内部下沉的纯命令行选项解析、
// OpenSSH 转发规格构造、退出码投影与执行环境配置推导辅助函数。
//
// 核心约束：
//   - 归属 LayerEntry，0 外部三方依赖、0 init()、0 可变包级 var、0 //nolint:；
//   - 所有导出类型与函数由父包 clikit 原样别名或薄包装重导出，保持对外 API 100% 不变。
package optkit

import (
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// 规范进程退出码常量，与父包 clikit 保持逐一一致。
const (
	// ExitOK 表示命令成功退出。
	ExitOK = 0
	// ExitGeneral 表示通用运行期错误、诊断不健康或资源关闭阶段故障。
	ExitGeneral = 1
	// ExitUsage 表示命令行子命令或选项参数语法错误。
	ExitUsage = 2
	// ExitSSHError 对齐 OpenSSH ssh(1) 约定，表示 SSH 建连、认证、启动前拒绝或未知终态故障。
	ExitSSHError = 255
	// ExitSignalBase 为 POSIX 信号终止退出码基址（128 + signal）。
	ExitSignalBase = 128
)

// ErrUsage 跨包只读重导出 cliflag.ErrUsage，与父包 clikit.ErrUsage 共享唯一权威不可变语法错误哨兵。
var ErrUsage = cliflag.ErrUsage

// EnsureLocalizer 返回可用的不可变 Localizer；当 loc 为 nil 或无效时从内置词库回退英文。
func EnsureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	if loc != nil && loc.IsValid() {
		return loc
	}
	if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
		return def
	}
	return nil
}
