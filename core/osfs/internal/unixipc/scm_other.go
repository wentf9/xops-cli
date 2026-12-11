//go:build !unix

package unixipc

import (
	"net"

	"github.com/wentf9/xops-cli/core/ports"
)

func Supported() bool { return false }

func SendFD(*net.UnixConn, int) error { return ports.ErrUnsupported }

func RecvFD(*net.UnixConn) (int, error) { return -1, ports.ErrUnsupported }

func CloseFD(int) {}

func TerminalSize(int) (zero ports.TerminalSize, err error) { return zero, ports.ErrUnsupported }
