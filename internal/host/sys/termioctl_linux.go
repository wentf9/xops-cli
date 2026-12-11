//go:build linux || aix || solaris || zos

package sys

import "golang.org/x/sys/unix"

const (
	TermiosReadIoctl = unix.TCGETS
	// TermiosWriteIoctl 选用 TCSETSW 等待输出排空再生效，避免截断在途输出或误清输入缓冲。
	TermiosWriteIoctl = unix.TCSETSW
)
