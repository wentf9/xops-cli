package sys

import "os"

// streamTTYProbeResult 承载单句柄原生终端探测结论；零值恒为非 TTY（fail-closed）。
type streamTTYProbeResult struct {
	isTTY bool
}

// IsStreamTTY 检测传入流对象是否为指向宿主真实 TTY/控制台的 *os.File；
// 非 *os.File、nil 或管道/普通文件一律失败关闭返回 false（零匿名接口断言，供组合根桥接 LayerEntry）。
func IsStreamTTY(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	return probeStreamFileTTYOS(f).isTTY
}
