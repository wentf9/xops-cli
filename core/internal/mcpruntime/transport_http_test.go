package mcpruntime

import (
	"errors"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestCheckLoopbackHostName_PreservesPolicyMessage(t *testing.T) {
	err := checkLoopbackHostName("8.8.8.8")
	if !errors.Is(err, ErrNonLoopbackAddress) {
		t.Fatalf("非回环主机期望 ErrNonLoopbackAddress，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyMCPNonLoopbackHost {
		t.Fatalf("ErrorID 期望 %q，实际 ok=%v id=%q", domi18n.KeyMCPNonLoopbackHost, ok, id)
	}
	if !strings.Contains(err.Error(), "127.0.0.1 / ::1 / localhost") || !strings.Contains(err.Error(), "8.8.8.8") {
		t.Fatalf("错误文本必须保留回环策略说明与主机地址，实际=%q", err.Error())
	}
}

func TestValidateHTTPBindPolicy_FailClosedNonLoopbackRequiresTokenVerifier(t *testing.T) {
	if err := validateHTTPBindPolicy("127.0.0.1:8080", false, false); err != nil {
		t.Fatalf("回环地址默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("localhost:8080", false, false); err != nil {
		t.Fatalf("localhost 默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("[::1]:8080", false, false); err != nil {
		t.Fatalf("IPv6 回环默认应放行，实际=%v", err)
	}
	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", ":8080", "10.0.0.5:8080"} {
		if err := validateHTTPBindPolicy(addr, false, false); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未放行非回环 %q 期望 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, false, true); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未设 AllowNonLoopbackHTTP 时 %q 即使有 TokenVerifier 仍应返回 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, false); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("非回环 %q 且缺 TokenVerifier 必须 fail-closed 返回 ErrInvalidConfig，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, true); err != nil {
			t.Fatalf("非回环 %q 且已配 TokenVerifier 应放行，实际=%v", addr, err)
		}
	}
	if err := validateHTTPBindPolicy("127.0.0.1:8080", true, false); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("AllowNonLoopbackHTTP=true 且缺 TokenVerifier 即使监听回环也须 fail-closed，实际=%v", err)
	}
}
