// Package progressui 提供零外部依赖的纯 Go ANSI 终端文件传输进度条渲染器（ADR-020 §2.2.3）。
//
// 核心架构与安全不变量：
//   - 归属 LayerEntry：仅依赖 Go 纯内存标准库、core/conc、core/events 与 internal/i18n，
//     零第三方依赖、零 os/syscall/unsafe/path/filepath 导入、零 //nolint:、零 init()、零可变包级 var；
//   - 仅向调用方注入的 stderr 输出，绝不触碰 stdout（零污染 --json 或管道数据面）；
//   - 遇非 TTY、--quiet/-q、--json 或显式禁用自动静默 no-op；
//   - 默认 80ms 最小节流刷新间隔，保证末帧（100%/完成态）渲染并以 \r\x1b[K 清行退场；
//   - 全部后台流消费均经 core/conc.Nursery 托管，0 裸 go 语句、0 goroutine 泄漏。
package progressui
