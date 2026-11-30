//go:build linux

package tun_test

import (
	"context"
	"errors"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/tun"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.uber.org/goleak"
)

// TestLinuxTUNRejectsL2Ethernet 验证 Linux 原生驱动按 ADR-019 A1 诚实拒绝 L2 以太网模式（返回包装 ports.ErrUnsupported 的
// KeyForwardTUNL2Unsupported 结构化错误），同时不影响 tun_test.go 中经 mock driverOpener 驱动的 TCK 套件。
func TestLinuxTUNRejectsL2Ethernet(t *testing.T) {
	defer goleak.VerifyNone(t)
	dev := tun.NewSystemTUNDevice()
	spec, err := ports.NewTUNSpec(ports.TUNModeEthernet, ports.TUNUnitAny, 0)
	if err != nil {
		t.Fatalf("NewTUNSpec(ethernet) 失败: %v", err)
	}
	_, _, err = dev.OpenLocalTUN(context.Background(), spec)
	if !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("Linux OpenLocalTUN(ethernet) = %v, 期望 ErrUnsupported", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyForwardTUNL2Unsupported {
		t.Fatalf("ErrorID = (%q, %v), 期望 %q", id, ok, domi18n.KeyForwardTUNL2Unsupported)
	}
	cat, cErr := i18n.LoadCatalog()
	if cErr != nil {
		t.Fatalf("LoadCatalog 失败: %v", cErr)
	}
	if rendered := cat.For(domi18n.LocaleEn).RenderError(err); rendered != err.Error() {
		t.Fatalf("enLoc.RenderError(err) = %q, 期望与 err.Error()=%q 完全等值", rendered, err.Error())
	}
}
