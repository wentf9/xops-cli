//go:build !unix

package unixipc

import (
	"net"

	"github.com/wentf9/xops-cli/core/ports"
)

// Supported 报告当前平台是否支持 Unix SCM_RIGHTS 单 FD 传递与 TIOCGWINSZ 查询原语（非 Unix 恒返回 false）。
func Supported() bool { return false }

// SendFD 在非 Unix 平台上固定返回 ports.ErrUnsupported。
func SendFD(*net.UnixConn, int) error { return ports.ErrUnsupported }

// RecvFD 在非 Unix 平台上固定返回 ports.ErrUnsupported。
func RecvFD(*net.UnixConn) (int, error) { return -1, ports.ErrUnsupported }

// CloseFD 在非 Unix 平台上为空操作。
func CloseFD(int) {}

// TerminalSize 在非 Unix 平台上固定返回 ports.ErrUnsupported。
func TerminalSize(int) (zero ports.TerminalSize, err error) { return zero, ports.ErrUnsupported }
