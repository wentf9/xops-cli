package assembly

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestFormatRememberTargetLabel(t *testing.T) {
	u, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	ch, err := netaddr.ParseCanonicalHost("198.51.100.30")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 2222)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	if got := formatRememberTargetLabel(u, ep, "node-7a3c9e1b"); got != "ops@198.51.100.30:2222" {
		t.Fatalf("期望 user@host:port 而非哈希 NodeID，实际=%q", got)
	}
	var zeroUser option.Username
	var zeroEP netaddr.Endpoint
	if got := formatRememberTargetLabel(zeroUser, zeroEP, "node-7a3c9e1b"); got != "node-7a3c9e1b" {
		t.Fatalf("缺省时应回退 fallback，实际=%q", got)
	}

	longHost, err := netaddr.ParseCanonicalHost(strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + ".example.com")
	if err != nil {
		t.Fatalf("ParseCanonicalHost(long): %v", err)
	}
	longEP, err := netaddr.NewEndpoint(longHost, 2200)
	if err != nil {
		t.Fatalf("NewEndpoint(long): %v", err)
	}
	gotLong := formatRememberTargetLabel(u, longEP, "node-long")
	if len(gotLong) > maxRememberSubjectBytes || !utf8.ValidString(gotLong) ||
		!strings.HasPrefix(gotLong, "ops@...") || !strings.HasSuffix(gotLong, ".example.com:2200") {
		t.Fatalf("超长 FQDN 裁剪异常: len=%d got=%q", len(gotLong), gotLong)
	}
}
