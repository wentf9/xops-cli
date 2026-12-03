// Package cliflag 提供 XOps v2 纯 Go 声明式命令行参数词法、解析与预扫描内核（ADR-022）。
//
// 核心架构契约：
//   - 原生归属 LayerEntry，零向上依赖（仅导入标准库、core/domain/{algebraic,i18n} 与 internal/i18n）；
//   - 0 新增三方依赖、0 init()、0 可变包级 var（仅保留唯一权威哨兵 ErrUsage）、0 //nolint:；
//   - 全部标志组与命令规格均为无状态纯函数返回值，静态经 ValidateSpec 校验 0 冲突与 0 非法零值；
//   - 统一驱动正式解析（Parse）与语言/JSON 预扫描（PreScan / PreScanBestEffort），
//     确保短选项簇、独立 -h 禁混写、OptionalSubcommand 单次跃迁与 4 种 StopPolicy 边界 100% 同源。
package cliflag

import "github.com/wentf9/xops-cli/internal/i18n"

// ErrUsage 是 CLI 命令行参数解析层的唯一权威不可变语法错误哨兵，
// 供 optkit、clikit 与各命令解析器跨包只读重导出共享。
var ErrUsage = i18n.Sentinel(i18n.KeyCLIUsage)
