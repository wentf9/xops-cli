package netaddr_test

import (
	jsonv2 "encoding/json/v2"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// TestExternalOpaqueContract 验证外部包经导出构造器使用 netaddr 值对象（遵循 //xops:opaque 契约）。
func TestExternalOpaqueContract(t *testing.T) {
	host, err := netaddr.ParseCanonicalHost("FE80::1%eth0")
	if err != nil {
		t.Fatalf("ParseCanonicalHost 失败: %v", err)
	}
	hp, err := netaddr.NewHostPort(host, 2222)
	if err != nil {
		t.Fatalf("NewHostPort 失败: %v", err)
	}
	ep, err := netaddr.NewEndpointFromHostPort(hp)
	if err != nil {
		t.Fatalf("NewEndpointFromHostPort 失败: %v", err)
	}
	if ep.String() != "[fe80::1%eth0]:2222" || ep.KnownHostsKey() != "[fe80::1%eth0]:2222" {
		t.Fatalf("外置包 Endpoint 格式化异常: str=%q kh=%q", ep.String(), ep.KnownHostsKey())
	}

	raw, err := jsonv2.Marshal(ep, jsonv2.Deterministic(true))
	if err != nil || string(raw) != `"[fe80::1%eth0]:2222"` {
		t.Fatalf("外置包 Marshal(Endpoint) = (%s, %v)", raw, err)
	}
	var decoded netaddr.Endpoint
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(ep) {
		t.Fatalf("外置包 Unmarshal(Endpoint) = (%+v, %v)", decoded, err)
	}
	assertExternalIPPrefixContract(t)
}

func assertExternalIPPrefixContract(t *testing.T) {
	t.Helper()
	pfx, err := netaddr.ParseIPPrefix("10.20.30.40/16")
	if err != nil || pfx.String() != "10.20.0.0/16" || pfx.Bits() != 16 || !pfx.Is4() {
		t.Fatalf("外置包 ParseIPPrefix 异常: pfx=%q bits=%d err=%v", pfx.String(), pfx.Bits(), err)
	}
	v4Host, _ := netaddr.ParseCanonicalHost("10.20.1.9")
	v4In6Host, _ := netaddr.ParseCanonicalHost("::ffff:10.20.1.9")
	if !pfx.ContainsHost(v4Host) || pfx.ContainsHost(v4In6Host) {
		t.Fatal("外置包 IPPrefix.ContainsHost 违反 R-M2 地址族隔离")
	}
	pfxRaw, err := jsonv2.Marshal(pfx, jsonv2.Deterministic(true))
	if err != nil || string(pfxRaw) != `"10.20.0.0/16"` {
		t.Fatalf("外置包 Marshal(IPPrefix) = (%s, %v)", pfxRaw, err)
	}
	var decodedPfx netaddr.IPPrefix
	if err := jsonv2.Unmarshal(pfxRaw, &decodedPfx); err != nil || !decodedPfx.Equal(pfx) {
		t.Fatalf("外置包 Unmarshal(IPPrefix) = (%+v, %v)", decodedPfx, err)
	}
}
