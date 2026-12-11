package yamlcodec

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"
	"go.yaml.in/yaml/v3"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestTextValidationHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	if !isIn("  HTTP ", "stdio", "http") || isIn("grpc", "stdio", "http") {
		t.Fatal("IsIn 判定异常")
	}
	if !isEmptyOrIn("  ", "a") || isEmptyOrIn("b", "a") {
		t.Fatal("IsEmptyOrIn 判定异常")
	}
	if !hasForbiddenControl("bad\x00val") || !hasForbiddenControl("bad\u2028val") || hasForbiddenControl("ok-value") {
		t.Fatal("HasForbiddenControl 判定异常")
	}
	if !isBlankOrControl("   ") || isBlankOrControl("") || isBlankOrControl("valid") {
		t.Fatal("IsBlankOrControl 判定异常")
	}
	if !isValidEnvVarName("XOPS_TOKEN_1") || isValidEnvVarName("1BAD") || isValidEnvVarName("") {
		t.Fatal("IsValidEnvVarName 判定异常")
	}
	if fieldMask(true, false, true) != 5 {
		t.Fatal("FieldMask 位运算结果异常")
	}
}

func TestDurationAndNetworkValidationHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	posDur := algebraic.FromStdDuration(5 * time.Second)
	zeroDur := algebraic.ZeroDuration()
	if err := validatePositiveDurationPtr("timeout", &posDur); err != nil {
		t.Fatalf("正时长应通过校验: %v", err)
	}
	if err := validatePositiveDurationPtr("timeout", &zeroDur); err == nil {
		t.Fatal("零时长应被拒绝")
	}
	if err := validateListenAddr("mcp.listen", "[::1]:8443"); err != nil {
		t.Fatalf("合法 IPv6 监听地址应通过: %v", err)
	}
	if err := validateListenAddr("mcp.listen", "not-a-port"); err == nil {
		t.Fatal("非法监听地址应被拒绝")
	}
	if err := validateHTTPOriginURL("mcp.public_url", "https://mcp.example.com:8443/"); err != nil {
		t.Fatalf("合法 HTTP Origin 应通过: %v", err)
	}
	if err := validateHTTPOriginURL("mcp.public_url", "https://mcp.example.com/sub"); err == nil {
		t.Fatal("含子路径 Origin 应被拒绝")
	}
}

func TestYAMLStreamAndForwardAgentHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	dec := yaml.NewDecoder(bytes.NewReader([]byte("a: 1\n---\nb: 2\n")))
	var first map[string]int
	if err := dec.Decode(&first); err != nil {
		t.Fatalf("首文档解码失败: %v", err)
	}
	if err := rejectTrailingYAMLDocs(dec); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("尾随多文档期望 ErrCorruptData, 实际=%v", err)
	}

	if v, err := marshalForwardAgentSpec(option.DefaultForwardAgent()); err != nil || v != true {
		t.Fatalf("MarshalForwardAgentSpec(Default) = (%v, %v), 期望 (true, nil)", v, err)
	}
	if _, err := marshalForwardAgentSpec(option.UnsetForwardAgent()); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("MarshalForwardAgentSpec(Unset) 期望 ErrInvalidOption, 实际=%v", err)
	}
	if _, err := unmarshalForwardAgentYAML(nil); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("UnmarshalForwardAgentYAML(nil) 期望 ErrInvalidOption, 实际=%v", err)
	}

	entries, err := parseStrictSetPathEntries([]string{"~/.ssh/id_ed25519"})
	if err != nil || len(entries) != 1 || !slices.Equal(toStrings(entries), []string{"~/.ssh/id_ed25519"}) {
		t.Fatalf("ParseStrictSetPathEntries 异常: entries=%v err=%v", entries, err)
	}
	if _, err := parseStrictSetPathEntries([]string{" ~/.ssh/id_ed25519 "}); !errors.Is(err, option.ErrInvalidPathList) {
		t.Fatalf("首尾空白路径期望 ErrInvalidPathList, 实际=%v", err)
	}

	secErr := wrapSectionError("adhoc_rules", ports.ErrCorruptData)
	if !errors.Is(secErr, ports.ErrCorruptData) || secErr.Error() == "" {
		t.Fatalf("WrapSectionError 异常: %v", secErr)
	}
	idxErr := wrapSectionIndexError("adhoc_rules", 2, ports.ErrCorruptData)
	if !errors.Is(idxErr, ports.ErrCorruptData) || idxErr.Error() == "" {
		t.Fatalf("WrapSectionIndexError 异常: %v", idxErr)
	}
}
