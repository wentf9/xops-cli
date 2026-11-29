package plan

import (
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// FuzzParseDigestsAndHandleID 对摘要与句柄标识解析器执行模糊测试，验证合法输入严格双射往返且无 panic。
func FuzzParseDigestsAndHandleID(f *testing.F) {
	f.Add("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Add("sha256:UPPERCASE")
	f.Add("handle-01")
	f.Add("bad:colon")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		assertDigestAndHandleIDRoundTrip(t, raw)
	})
}

func assertDigestAndHandleIDRoundTrip(t *testing.T, raw string) {
	t.Helper()
	if hd, err := ParseHopDigest(raw); err == nil {
		if hd2, err := ParseHopDigest(hd.String()); err != nil || !hd.Equal(hd2) {
			t.Fatalf("HopDigest 往返失败: %v", err)
		}
	}
	if pd, err := ParsePlanDigest(raw); err == nil {
		if pd2, err := ParsePlanDigest(pd.String()); err != nil || !pd.Equal(pd2) {
			t.Fatalf("PlanDigest 往返失败: %v", err)
		}
	}
	if hi, err := ParseHandleID(raw); err == nil {
		if hi2, err := ParseHandleID(hi.String()); err != nil || !hi.Equal(hi2) {
			t.Fatalf("HandleID 往返失败: %v", err)
		}
	}
}

// FuzzSealedConnectionPlanJSON 对 SealedConnectionPlan JSON 解码与防篡改重算执行模糊测试。
func FuzzSealedConnectionPlanJSON(f *testing.F) {
	f.Add(`null`)
	f.Add(`{}`)
	f.Add(`{"hops":[]}`)
	f.Add(`{"hops":[null]}`)
	if seed := buildRichPlanFuzzSeed(); seed != "" {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data string) {
		var p SealedConnectionPlan
		if err := jsonv2.Unmarshal([]byte(data), &p); err != nil {
			if p.IsValid() {
				t.Fatal("解码失败后 SealedConnectionPlan 必须保持零值无效")
			}
			return
		}
		if !p.IsValid() {
			t.Fatal("解码成功但 SealedConnectionPlan 无效")
		}
		raw, err := p.CanonicalJSON()
		if err != nil {
			t.Fatalf("重编码 CanonicalJSON 失败: %v", err)
		}
		var p2 SealedConnectionPlan
		if err := jsonv2.Unmarshal(raw, &p2); err != nil || !p2.Equal(p) {
			t.Fatalf("SealedConnectionPlan 二次往返失败: err=%v", err)
		}
	})
}

func buildRichPlanFuzzSeed() string {
	fp, err := inventory.ParseKeyFingerprint("SHA256:" + strings.Repeat("A", 43))
	if err != nil {
		return ""
	}
	auth, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{fp}, true)
	if err != nil {
		return ""
	}
	ep, err := netaddr.ParseEndpoint("app01.corp:22")
	if err != nil {
		return ""
	}
	lc, err := option.NewLocalSanitizedCmd("echo %T %h")
	if err != nil {
		return ""
	}
	layer := option.UnsetOptionLayer().WithForwardAgent(true).WithPermitLocalCommand(true).WithLocalCommand(lc)
	pol, err := option.ResolveEffectivePolicy(option.OriginOpenSSHVirtual, ep, layer, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		return ""
	}
	user, err := option.ParseUsername("deploy")
	if err != nil {
		return ""
	}
	hop, err := NewHopSpecFromAuth(0, "app-01", user, auth, pol)
	if err != nil {
		return ""
	}
	fqdn, err := netaddr.ParseCanonicalHost("app01.prod.corp.local")
	if err != nil {
		return ""
	}
	resolved, err := netaddr.ParseEndpoint("192.0.2.10:22")
	if err != nil {
		return ""
	}
	hop, err = hop.WithFrozenCanonical(algebraic.Some(fqdn), algebraic.Some(resolved))
	if err != nil {
		return ""
	}
	pl, err := SealConnectionPlan(hop)
	if err != nil {
		return ""
	}
	raw, err := pl.CanonicalJSON()
	if err != nil {
		return ""
	}
	return string(raw)
}
