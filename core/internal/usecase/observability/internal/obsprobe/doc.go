// Package obsprobe 提供可观测性用例的远端指标/日志解析与探测纯辅助。
package obsprobe

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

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
