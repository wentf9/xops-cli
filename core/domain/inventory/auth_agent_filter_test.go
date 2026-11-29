package inventory_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

func mustAgentFP(t *testing.T, id int) inventory.KeyFingerprint {
	t.Helper()
	sum := sha256.Sum256([]byte("agent-fp-" + strconv.Itoa(id)))
	raw := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	fp, err := inventory.ParseKeyFingerprint(raw)
	if err != nil {
		t.Fatalf("ParseKeyFingerprint(%q) 失败: %v", raw, err)
	}
	return fp
}

// TestAuthAgentFingerprintFilterAndCanonical 验证 B1 AuthAgent 指纹过滤、防御拷贝、去重上限、规范摘要与 JSON/v2 编解码。
func TestAuthAgentFingerprintFilterAndCanonical(t *testing.T) {
	assertAuthAgentCompatAndDefensiveCopy(t)
	assertAuthAgentFilterErrorsAndLimits(t)
	assertAuthAgentDigestAndJSONRoundTrip(t)
}

func assertAuthAgentCompatAndDefensiveCopy(t *testing.T) {
	t.Helper()
	// 原 NewAuthAgent 构造器保持向后兼容（无指纹过滤、IdentitiesOnly=false）。
	plain, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil || !plain.IsValid() || plain.IdentitiesOnly() || len(plain.AllowedFingerprints()) != 0 {
		t.Fatalf("NewAuthAgent 兼容构造异常: err=%v idOnly=%v fps=%v", err, plain.IdentitiesOnly(), plain.AllowedFingerprints())
	}

	fp1 := mustAgentFP(t, 'A')
	fp2 := mustAgentFP(t, 'B')
	input := []inventory.KeyFingerprint{fp1, fp2, fp1}
	spec, err := inventory.ParseAgentSpec("/run/user/1000/agent.sock")
	if err != nil {
		t.Fatalf("ParseAgentSpec 失败: %v", err)
	}
	filtered, err := inventory.NewAuthAgentWithFilter(algebraic.Some(spec), input, true)
	if err != nil || !filtered.IsValid() || !filtered.IdentitiesOnly() {
		t.Fatalf("NewAuthAgentWithFilter 失败: err=%v", err)
	}
	// 篡改入参与返回值切片均不得影响不可变对象内部状态。
	input[0] = mustAgentFP(t, 'Z')
	got := filtered.AllowedFingerprints()
	if !slices.EqualFunc(got, []inventory.KeyFingerprint{fp1, fp2}, inventory.KeyFingerprint.Equal) {
		t.Fatalf("保序去重或防御拷贝失败: got=%v", got)
	}
	got[0] = mustAgentFP(t, 'Y')
	if !filtered.AllowedFingerprints()[0].Equal(fp1) {
		t.Fatal("AllowedFingerprints 必须返回防御性副本")
	}

	// MCP 强语义：允许空 allowedFingerprints 搭配 identitiesOnly=true（运行期返回 0 密钥）。
	mcpStrict, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), nil, true)
	if err != nil || !mcpStrict.IsValid() || !mcpStrict.IdentitiesOnly() || len(mcpStrict.AllowedFingerprints()) != 0 {
		t.Fatalf("空指纹+IdentitiesOnly=true 应合法以支撑 MCP 强语义: err=%v", err)
	}
	if inventory.EqualAuthMethod(plain, mcpStrict) {
		t.Fatal("IdentitiesOnly 差异必须使 EqualAuthMethod 返回 false")
	}
}

func assertAuthAgentFilterErrorsAndLimits(t *testing.T) {
	t.Helper()
	var zeroAgent inventory.AgentSpec
	if _, err := inventory.NewAuthAgentWithFilter(algebraic.Some(zeroAgent), nil, false); !errors.Is(err, inventory.ErrInvalidAuthMethod) {
		t.Fatalf("非法 AgentSpec 应返回 ErrInvalidAuthMethod，实际=%v", err)
	}
	var zeroFP inventory.KeyFingerprint
	if _, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{zeroFP}, true); !errors.Is(err, inventory.ErrInvalidAuthMethod) {
		t.Fatalf("零值 KeyFingerprint 应返回 ErrInvalidAuthMethod，实际=%v", err)
	}
	// 构造 65 个不重复指纹应触发 MaxAllowedAgentFingerprints(64) 上限拒绝。
	tooMany := make([]inventory.KeyFingerprint, 65)
	for i := range tooMany {
		tooMany[i] = mustAgentFP(t, 100+i)
	}
	if _, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), tooMany, true); !errors.Is(err, inventory.ErrInvalidAuthMethod) {
		t.Fatalf("超过 64 个指纹应返回 ErrInvalidAuthMethod，实际=%v", err)
	}
	if okAgent, err := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), tooMany[:64], true); err != nil || len(okAgent.AllowedFingerprints()) != 64 {
		t.Fatalf("精确 64 个指纹应允许: err=%v", err)
	}
}

func assertAuthAgentDigestAndJSONRoundTrip(t *testing.T) {
	t.Helper()
	fp1 := mustAgentFP(t, 'A')
	fp2 := mustAgentFP(t, 'B')
	aPlain, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	aIDOnly, _ := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), nil, true)
	aFP1, _ := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{fp1}, true)
	aFP12, _ := inventory.NewAuthAgentWithFilter(algebraic.None[inventory.AgentSpec](), []inventory.KeyFingerprint{fp1, fp2}, true)

	assertDistinctAuthMethodDigests(t, aPlain, aIDOnly, aFP1, aFP12)
	assertAuthAgentJSONCompatAndMasks(t, fp1, aPlain, aIDOnly, aFP12)
}

func assertDistinctAuthMethodDigests(t *testing.T, methods ...inventory.AuthMethod) {
	t.Helper()
	digests := make([][]byte, 0, len(methods))
	for _, m := range methods {
		var buf bytes.Buffer
		if err := inventory.WriteAuthMethodCanonical(&buf, m); err != nil {
			t.Fatalf("WriteAuthMethodCanonical 失败: %v", err)
		}
		if slices.ContainsFunc(digests, func(prev []byte) bool { return bytes.Equal(prev, buf.Bytes()) }) {
			t.Fatal("AuthAgent 过滤字段变更必须改变规范摘要")
		}
		digests = append(digests, slices.Clone(buf.Bytes()))
	}
}

func assertAuthAgentJSONCompatAndMasks(t *testing.T, fp1 inventory.KeyFingerprint, aPlain, aIDOnly, aFP12 *inventory.AuthAgent) {
	t.Helper()
	for _, m := range []inventory.AuthMethod{aPlain, aIDOnly, aFP12} {
		var buf bytes.Buffer
		if err := inventory.MarshalAuthMethodTo(jsontext.NewEncoder(&buf), m); err != nil {
			t.Fatalf("MarshalAuthMethodTo 失败: %v", err)
		}
		got, err := inventory.UnmarshalAuthMethodFrom(jsontext.NewDecoder(bytes.NewReader(buf.Bytes())))
		if err != nil || !inventory.EqualAuthMethod(got, m) {
			t.Fatalf("AuthAgent JSON 往返失败: err=%v raw=%s", err, buf.String())
		}
	}
	legacy, err := inventory.UnmarshalAuthMethodFrom(jsontext.NewDecoder(strings.NewReader(`{"kind":"agent"}`)))
	if err != nil || !inventory.EqualAuthMethod(legacy, aPlain) {
		t.Fatalf("旧版 agent JSON 兼容解码失败: err=%v", err)
	}
	for _, badJSON := range []string{
		`{"kind":"password","identities_only":true}`,
		`{"kind":"password","allowed_fingerprints":["` + fp1.String() + `"]}`,
	} {
		if _, err := inventory.UnmarshalAuthMethodFrom(jsontext.NewDecoder(strings.NewReader(badJSON))); !errors.Is(err, inventory.ErrInvalidAuthMethod) {
			t.Fatalf("跨变体污染 JSON %s 应拒绝，实际=%v", badJSON, err)
		}
	}
	rawVal, err := jsonv2.Marshal(*aFP12, jsonv2.Deterministic(true))
	if err != nil || !strings.Contains(string(rawVal), `"identities_only":true`) || !strings.Contains(string(rawVal), fp1.String()) {
		t.Fatalf("AuthAgent 值接收者 MarshalJSONTo 异常: raw=%s err=%v", rawVal, err)
	}
}
