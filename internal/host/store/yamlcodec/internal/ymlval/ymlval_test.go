package ymlval_test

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
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
)

func TestTextValidationHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	if !ymlval.IsIn("  HTTP ", "stdio", "http") || ymlval.IsIn("grpc", "stdio", "http") {
		t.Fatal("IsIn 判定异常")
	}
	if !ymlval.IsEmptyOrIn("  ", "a") || ymlval.IsEmptyOrIn("b", "a") {
		t.Fatal("IsEmptyOrIn 判定异常")
	}
	if !ymlval.HasForbiddenControl("bad\x00val") || !ymlval.HasForbiddenControl("bad\u2028val") || ymlval.HasForbiddenControl("ok-value") {
		t.Fatal("HasForbiddenControl 判定异常")
	}
	if !ymlval.IsBlankOrControl("   ") || ymlval.IsBlankOrControl("") || ymlval.IsBlankOrControl("valid") {
		t.Fatal("IsBlankOrControl 判定异常")
	}
	if !ymlval.IsValidEnvVarName("XOPS_TOKEN_1") || ymlval.IsValidEnvVarName("1BAD") || ymlval.IsValidEnvVarName("") {
		t.Fatal("IsValidEnvVarName 判定异常")
	}
	if ymlval.FieldMask(true, false, true) != 5 {
		t.Fatal("FieldMask 位运算结果异常")
	}
}

func TestDurationAndNetworkValidationHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	posDur := algebraic.FromStdDuration(5 * time.Second)
	zeroDur := algebraic.ZeroDuration()
	if err := ymlval.ValidatePositiveDurationPtr("timeout", &posDur); err != nil {
		t.Fatalf("正时长应通过校验: %v", err)
	}
	if err := ymlval.ValidatePositiveDurationPtr("timeout", &zeroDur); err == nil {
		t.Fatal("零时长应被拒绝")
	}
	if err := ymlval.ValidateListenAddr("mcp.listen", "[::1]:8443"); err != nil {
		t.Fatalf("合法 IPv6 监听地址应通过: %v", err)
	}
	if err := ymlval.ValidateListenAddr("mcp.listen", "not-a-port"); err == nil {
		t.Fatal("非法监听地址应被拒绝")
	}
	if err := ymlval.ValidateHTTPOriginURL("mcp.public_url", "https://mcp.example.com:8443/"); err != nil {
		t.Fatalf("合法 HTTP Origin 应通过: %v", err)
	}
	if err := ymlval.ValidateHTTPOriginURL("mcp.public_url", "https://mcp.example.com/sub"); err == nil {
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
	if err := ymlval.RejectTrailingYAMLDocs(dec); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("尾随多文档期望 ErrCorruptData, 实际=%v", err)
	}

	if v, err := ymlval.MarshalForwardAgentSpec(option.DefaultForwardAgent()); err != nil || v != true {
		t.Fatalf("MarshalForwardAgentSpec(Default) = (%v, %v), 期望 (true, nil)", v, err)
	}
	if _, err := ymlval.MarshalForwardAgentSpec(option.UnsetForwardAgent()); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("MarshalForwardAgentSpec(Unset) 期望 ErrInvalidOption, 实际=%v", err)
	}
	if _, err := ymlval.UnmarshalForwardAgentYAML(nil); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("UnmarshalForwardAgentYAML(nil) 期望 ErrInvalidOption, 实际=%v", err)
	}

	entries, err := ymlval.ParseStrictSetPathEntries([]string{"~/.ssh/id_ed25519"})
	if err != nil || len(entries) != 1 || !slices.Equal(ymlval.ToStrings(entries), []string{"~/.ssh/id_ed25519"}) {
		t.Fatalf("ParseStrictSetPathEntries 异常: entries=%v err=%v", entries, err)
	}
	if _, err := ymlval.ParseStrictSetPathEntries([]string{" ~/.ssh/id_ed25519 "}); !errors.Is(err, option.ErrInvalidPathList) {
		t.Fatalf("首尾空白路径期望 ErrInvalidPathList, 实际=%v", err)
	}

	secErr := ymlval.WrapSectionError("adhoc_rules", ports.ErrCorruptData)
	if !errors.Is(secErr, ports.ErrCorruptData) || secErr.Error() == "" {
		t.Fatalf("WrapSectionError 异常: %v", secErr)
	}
	idxErr := ymlval.WrapSectionIndexError("adhoc_rules", 2, ports.ErrCorruptData)
	if !errors.Is(idxErr, ports.ErrCorruptData) || idxErr.Error() == "" {
		t.Fatalf("WrapSectionIndexError 异常: %v", idxErr)
	}
}
