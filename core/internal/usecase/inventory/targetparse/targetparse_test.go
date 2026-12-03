package targetparse_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

// TestParseSpec_DelegatesStrictPortToNetaddr 验证 targetparse 删除重复端口解析器后，
// 严格复用 netaddr.ParsePort 拒绝 0、前导零、越界与非数字端口，并同时包装 ErrInvalidTarget 与 netaddr.ErrInvalidPort。
func TestParseSpec_DelegatesStrictPortToNetaddr(t *testing.T) {
	validCases := []struct {
		raw      string
		wantHost string
		wantPort uint16
	}{
		{"web.example.com:22", "web.example.com", 22},
		{"ops@10.0.0.1:2222", "10.0.0.1", 2222},
		{"[2001:db8::1]:65535", "2001:db8::1", 65535},
		{"root@[::1]:1", "::1", 1},
	}
	for _, tc := range validCases {
		got, err := targetparse.ParseSpec(tc.raw, resolver.ErrInvalidTarget)
		if err != nil {
			t.Fatalf("ParseSpec(%q) 意外失败: %v", tc.raw, err)
		}
		if got.OrigHost.String() != tc.wantHost || got.Port.OrElse(0) != tc.wantPort {
			t.Fatalf("ParseSpec(%q) 失配: host=%q port=%v", tc.raw, got.OrigHost.String(), got.Port)
		}
	}

	invalidPortCases := []string{
		"web:0",
		"web:022",
		"web:00",
		"web:65536",
		"web:99999",
		"web:-1",
		"web:+22",
		"web:abc",
		"web:",
		"[2001:db8::1]:0",
		"[2001:db8::1]:022",
		"[2001:db8::1]:65536",
		"[2001:db8::1]:",
	}
	for _, raw := range invalidPortCases {
		if _, err := targetparse.ParseSpec(raw, resolver.ErrInvalidTarget); !errors.Is(err, resolver.ErrInvalidTarget) || !errors.Is(err, netaddr.ErrInvalidPort) {
			t.Fatalf("ParseSpec(%q) 期望同时命中 ErrInvalidTarget 与 netaddr.ErrInvalidPort，实际=%v", raw, err)
		}
	}
}
