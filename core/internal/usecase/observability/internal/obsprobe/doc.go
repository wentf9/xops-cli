// Package obsprobe 是 observability 用例包的无环内部纯辅助叶包（ADR-020 P0-T1 结构预拆分）：
//
//   - 承载 5 个失败关闭领域枚举（LogTargetKind / ProcessSortBy / GUIActionKind / ScrollDirection / GUISessionKind）
//     及其文本编解码、日志目标值对象 LogTarget 与指标/GUI 纯数据 DTO；
//   - 承载 POSIX 强校验 GUI 输入校验器与硬化 Bourne 脚本构造器、远端日志/指标采集命令构造器；
//   - 承载纯 Go 零 CGO 截图解码/防解压炸弹/等比压缩、有界 NDJSON 指标流解析器与固定容量泛型环形队列。
//
// 本包零 I/O、零门控、零连接池依赖；父包 observability 经类型别名、常量与薄包装函数原样重导出全部公开符号，
// 对 core/engine 与 mcpruntime 等调用方保持 100% API 与语义不变。
package obsprobe

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 父包 observability 重导出的不可变哨兵错误（同一实例，errors.Is 恒等价）。
var (
	ErrInvalidRequest    = domi18n.Sentinel(domi18n.KeyUCObsInvalidRequest)
	ErrInvalidLogTarget  = domi18n.Sentinel(domi18n.KeyUCObsInvalidLogTarget)
	ErrInvalidGUIInput   = domi18n.Sentinel(domi18n.KeyUCObsInvalidGUIInput)
	ErrScreenshotInvalid = domi18n.Sentinel(domi18n.KeyUCObsScreenshotInvalid)
)

const (
	maxMetricsLineBytes     = 256 << 10
	maxUptimeSeconds        = 100 * 365 * 24 * 3600
	maxGUITypeTextBytes     = 4096
	maxGUIClicks            = 100
	screenshotStartMarker   = "XOPS_GUI_SHOT_BEGIN_V2"
	screenshotEndMarker     = "XOPS_GUI_SHOT_END_V2"
	maxScreenshotRawBytes   = 32 << 20
	maxScreenshotDim        = 16384
	maxScreenshotPixels     = 64_000_000
	screenshotTargetMaxEdge = 1280
	screenshotJPEGQuality   = 75
)

func pickIf[T any](cond bool, y, n T) T {
	if cond {
		return y
	}
	return n
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
