package security_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/security"
)

// TestValidateAndMatchGlobSingleSource 验证 core/domain/security 导出的单一真源 UTF-8 Glob 原语：
// 覆盖多字节 UTF-8 码点、'*'/'?'/'[...]' 范围与取反、字面量反斜杠以及非法括号/控制/Bidi 拒绝。
func TestValidateAndMatchGlobSingleSource(t *testing.T) {
	assertGlobMatchCases(t)
	assertGlobRejectCases(t)
	assertIsValidNodeIDCases(t)
}

func assertGlobMatchCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		// 基础 '*' 与 '?' 语义（跨 '/'、'\' 与换行）。
		{"*", "", true},
		{"*", "prod/web\\01\nline2", true},
		{"?", "", false},
		{"?", "a", true},
		{"?", "中", true},
		{"?", "中文", false},
		{"prod-*-?", "prod-us-east-1", true},
		{"prod-*-?", "prod-us-east-", false},
		{"a***b", "ab", true},
		{"a***b", "a12345b", true},
		{"a***b", "a12345c", false},
		// '\' 恒为字面量字符（OS 无关）。
		{`dir\file-*`, `dir\file-01`, true},
		{`dir\file-*`, `dir/file-01`, false},
		// '[...]' 字符类、范围、取反（^ 与 !）、首尾 ']' / '-' 边界与 UTF-8 码点范围。
		{"node-[0-9]", "node-0", true},
		{"node-[0-9]", "node-9", true},
		{"node-[0-9]", "node-a", false},
		{"node-[^0-9]", "node-a", true},
		{"node-[^0-9]", "node-中", true},
		{"node-[^0-9]", "node-5", false},
		{"node-[!a-z]", "node-A", true},
		{"node-[!a-z]", "node-m", false},
		{"tag-[α-ω]", "tag-λ", true},
		{"tag-[α-ω]", "tag-a", false},
		{"tag-[^α-ω]", "tag-a", true},
		{"tag-[^α-ω]", "tag-λ", false},
		{"节点-?-[一-龥]", "节点-甲-中", true},
		{"节点-?-[一-龥]", "节点-甲乙-中", false},
		{"x-[]a]", "x-]", true},
		{"x-[]a]", "x-a", true},
		{"x-[]a]", "x-b", false},
		{"x-[a-]", "x-a", true},
		{"x-[a-]", "x--", true},
		{"x-[-a]", "x--", true},
		{"x-[-a]", "x-a", true},
	}
	for _, tc := range cases {
		if err := security.ValidateGlob(tc.pattern); err != nil {
			t.Fatalf("ValidateGlob(%q) 不应失败: %v", tc.pattern, err)
		}
		got, err := security.MatchGlob(tc.pattern, tc.target)
		if err != nil || got != tc.want {
			t.Fatalf("MatchGlob(%q, %q) = (%v, %v), want (%v, nil)", tc.pattern, tc.target, got, err, tc.want)
		}
	}
}

func assertGlobRejectCases(t *testing.T) {
	t.Helper()
	badPatterns := []string{
		"",
		"[",
		"[abc",
		"[]",
		"[^]",
		"[!]",
		"[a-",
		"[z-a]",
		"[ω-α]",
		"bad\x00pat",
		"bad\npat",
		"bad\rpat",
		"bad\u202epat",
		"bad\u200bpat",
		string([]byte{0xff, 'a'}),
	}
	for _, pat := range badPatterns {
		if err := security.ValidateGlob(pat); !errors.Is(err, security.ErrInvalidGlob) {
			t.Fatalf("ValidateGlob(%q) 期望 ErrInvalidGlob，实际=%v", pat, err)
		}
		if matched, err := security.MatchGlob(pat, "prod-01"); matched || !errors.Is(err, security.ErrInvalidGlob) {
			t.Fatalf("MatchGlob(%q, prod-01) 期望 (false, ErrInvalidGlob)，实际=(%v, %v)", pat, matched, err)
		}
	}
	if matched, err := security.MatchGlob("*", string([]byte{'a', 0xff})); matched || !errors.Is(err, security.ErrInvalidGlob) {
		t.Fatalf("MatchGlob 非法 UTF-8 目标期望 (false, ErrInvalidGlob)，实际=(%v, %v)", matched, err)
	}
}

func assertIsValidNodeIDCases(t *testing.T) {
	t.Helper()
	for _, good := range []string{
		"prod-01",
		"alice@10.0.0.1:2222",
		"节点-生产-01",
		strings.Repeat("a", 128),
	} {
		if !security.IsValidNodeID(good) {
			t.Fatalf("IsValidNodeID(%q) 期望 true", good)
		}
	}
	for _, bad := range []string{
		"",
		"prod 01",
		"prod\t01",
		"prod\n01",
		"prod\u202e01",
		string([]byte{0xff}),
		strings.Repeat("a", 129),
	} {
		if security.IsValidNodeID(bad) {
			t.Fatalf("IsValidNodeID(%q) 期望 false", bad)
		}
	}
}
