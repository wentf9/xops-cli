package tun

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type driverOpener func(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, string, error)

//xops:opaque
//xops:failclosed
type SystemTUNDevice struct {
	opener driverOpener
	valid  bool
}

func NewSystemTUNDevice() *SystemTUNDevice {
	return &SystemTUNDevice{
		opener: openLocalTUNOS,
		valid:  true,
	}
}

func newSystemTUNDeviceWithOpener(opener driverOpener) *SystemTUNDevice {
	if opener == nil {
		return &SystemTUNDevice{}
	}
	return &SystemTUNDevice{
		opener: opener,
		valid:  true,
	}
}

func (d *SystemTUNDevice) OpenLocalTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, string, error) {
	if ctx == nil {
		return nil, "", ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if d == nil || !d.valid || d.opener == nil {
		return nil, "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemTUNDevice"))
	}
	if !spec.IsValid() {
		return nil, "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "TUNSpec"))
	}
	return d.opener(ctx, spec)
}
