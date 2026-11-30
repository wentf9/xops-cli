//go:build linux

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

func openLocalTUNOS(_ context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, string, error) {
	// ADR-019 §2.3 A1：L2 以太网模式明确失败关闭返回 ports.ErrUnsupported，仅允许 L3 point-to-point。
	if spec.Mode() == ports.TUNModeEthernet {
		return nil, "", domi18n.EF(ports.ErrUnsupported, domi18n.KeyForwardTUNL2Unsupported)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", mapLinuxTUNErr(err)
	}
	ifName, flags, err := linuxIfreqSpec(spec)
	if err != nil {
		_ = unix.Close(fd)
		return nil, "", err
	}
	ifr, err := unix.NewIfreq(ifName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, "", domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, "", mapLinuxTUNErr(err)
	}
	conn, err := newUnixTUNConn(fd, false)
	if err != nil {
		return nil, "", err
	}
	return conn, ifr.Name(), nil
}

func linuxIfreqSpec(spec ports.TUNSpec) (string, uint16, error) {
	switch spec.Mode() {
	case ports.TUNModePointToPoint:
		flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if spec.LocalUnit() == ports.TUNUnitAny {
			return "tun%d", flags, nil
		}
		return fmt.Sprintf("tun%d", spec.LocalUnit()), flags, nil
	case ports.TUNModeEthernet:
		return "", 0, domi18n.EF(ports.ErrUnsupported, domi18n.KeyForwardTUNL2Unsupported)
	default:
		return "", 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "TUNMode"))
	}
}

func mapLinuxTUNErr(err error) error {
	switch {
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENODEV), errors.Is(err, unix.ENXIO):
		return domi18n.WrapSentinel(ports.ErrUnsupported, err)
	default:
		return err
	}
}
