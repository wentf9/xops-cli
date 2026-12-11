//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package sys

import "golang.org/x/sys/unix"

const (
	TermiosReadIoctl = unix.TIOCGETA
	// TermiosWriteIoctl 选用 TIOCSETAW 等待输出排空再生效，避免截断在途输出或误清输入缓冲。
	TermiosWriteIoctl = unix.TIOCSETAW
)
