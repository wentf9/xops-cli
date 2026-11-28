package security

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"testing"
)

func TestBlockedCommandMatcherZeroAndEmptyContract(t *testing.T) {
	var zero BlockedCommandMatcher
	if zero.IsValid() || !zero.IsZero() || zero.Len() != 0 || zero.Patterns() != nil || zero.Equal(zero) {
		t.Fatal("零值 BlockedCommandMatcher 必须无效且零值永不相等")
	}
	if !zero.Matches("echo ok") || !zero.Matches("") {
		t.Fatal("零值 BlockedCommandMatcher.Matches 必须失败关闭返回 true")
	}
	if err := zero.WriteCanonical(&bytes.Buffer{}); !errors.Is(err, ErrInvalidGlob) {
		t.Fatalf("零值 WriteCanonical = %v, 期望 ErrInvalidGlob", err)
	}
	if _, err := zero.Digest(); !errors.Is(err, ErrInvalidGlob) {
		t.Fatalf("零值 Digest = %v, 期望 ErrInvalidGlob", err)
	}
	if _, err := jsonv2.Marshal(zero); !errors.Is(err, ErrInvalidGlob) {
		t.Fatalf("零值 JSON Marshal = %v, 期望 ErrInvalidGlob", err)
	}

	empty := EmptyBlockedCommandMatcher()
	emptyFromNew, err := NewBlockedCommandMatcher(nil)
	if err != nil || !empty.IsValid() || empty.IsZero() || empty.Len() != 0 || empty.Patterns() != nil || !empty.Equal(emptyFromNew) {
		t.Fatalf("EmptyBlockedCommandMatcher 状态异常: err=%v", err)
	}
	if empty.Matches("rm -rf /") || empty.Matches("") {
		t.Fatal("显式空 BlockedCommandMatcher 不应命中任意命令")
	}
	if err := empty.WriteCanonical(nil); !errors.Is(err, ErrNilWriter) {
		t.Fatalf("WriteCanonical(nil) = %v, 期望 ErrNilWriter", err)
	}
}

func TestBlockedCommandMatcherGlobSemanticsCanonicalAndJSON(t *testing.T) {
	input := []string{"curl*", "*.sh", "rm -rf /*", "*.sh", "*mkfs.[a-z0-9]*", "中文*命令"}
	m, err := NewBlockedCommandMatcher(input)
	if err != nil {
		t.Fatalf("NewBlockedCommandMatcher 失败: %v", err)
	}
	input[0] = "mutated"
	pats := m.Patterns()
	wantSorted := []string{"*.sh", "*mkfs.[a-z0-9]*", "curl*", "rm -rf /*", "中文*命令"}
	if !slices.Equal(pats, wantSorted) || m.Len() != len(wantSorted) {
		t.Fatalf("Patterns = %v, 期望 %v", pats, wantSorted)
	}
	pats[0] = "tampered"
	if !slices.Equal(m.Patterns(), wantSorted) {
		t.Fatal("修改 Patterns() 返回切片污染了内部状态")
	}

	assertBlockedMatcherMatches(t, m)
	assertBlockedMatcherCanonicalAndJSON(t, m)
}

func assertBlockedMatcherMatches(t *testing.T, m BlockedCommandMatcher) {
	t.Helper()
	// 验证 UTF-8 Glob 精确语义（非 RE2：*.sh 合法且匹配 deploy.sh；curl* 不退化匹配 cur）。
	for _, cmd := range []string{
		"deploy.sh", "nested/dir/install.sh", "curl https://example.com", "curl",
		"rm -rf /etc", "sudo mkfs.ext4 /dev/sda", "中文测试命令",
		"multi\nline.sh", "bad\xffutf8", // 非法 UTF-8 活跃黑名单下失败关闭阻断
	} {
		if !m.Matches(cmd) {
			t.Fatalf("期望命中黑名单: %q", cmd)
		}
	}
	for _, cmd := range []string{"cur", "cur -v", "ls -la", "deploy.sh.bak", "mkfs.EXT4"} {
		if m.Matches(cmd) {
			t.Fatalf("不应误拦合法命令: %q", cmd)
		}
	}
}

func assertBlockedMatcherCanonicalAndJSON(t *testing.T, m BlockedCommandMatcher) {
	t.Helper()
	mPerm, err := NewBlockedCommandMatcher([]string{"中文*命令", "rm -rf /*", "curl*", "*mkfs.[a-z0-9]*", "*.sh"})
	if err != nil || !m.Equal(mPerm) {
		t.Fatalf("不同排列构造应等价: err=%v", err)
	}
	d1, err1 := m.Digest()
	d2, err2 := mPerm.Digest()
	if err1 != nil || err2 != nil || !d1.Equal(d2) {
		t.Fatalf("同构匹配器 Digest 必须一致: errs=(%v,%v)", err1, err2)
	}
	dEmpty, err := EmptyBlockedCommandMatcher().Digest()
	if err != nil || d1.Equal(dEmpty) {
		t.Fatalf("非空与空匹配器 Digest 不得碰撞: err=%v", err)
	}
	raw, err := jsonv2.Marshal(m, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("JSON Marshal 失败: %v", err)
	}
	var decoded BlockedCommandMatcher
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(m) {
		t.Fatalf("JSON Unmarshal 往返失败: raw=%s err=%v", raw, err)
	}
	for _, badJSON := range []string{`null`, `[""]`, `["[unclosed"]`, `["bad\u202ebidi"]`} {
		var dst BlockedCommandMatcher
		if err := jsonv2.Unmarshal([]byte(badJSON), &dst); !errors.Is(err, ErrInvalidGlob) || dst.IsValid() {
			t.Fatalf("非法 JSON %s 应返回 ErrInvalidGlob 且重置零值: err=%v valid=%v", badJSON, err, dst.IsValid())
		}
	}
}

func TestBlockedCommandMatcherRejectsInvalidPatternsAndJoinLaws(t *testing.T) {
	for _, bad := range [][]string{
		{""}, {"[unclosed"}, {"[z-a]"}, {"bad\x00cmd"}, {"bad\ncmd"}, {"bidi\u202ecmd"}, {"\xff"},
	} {
		if m, err := NewBlockedCommandMatcher(bad); !errors.Is(err, ErrInvalidGlob) || m.IsValid() {
			t.Fatalf("NewBlockedCommandMatcher(%q) 应返回 ErrInvalidGlob: m=%+v err=%v", bad, m, err)
		}
	}
	a, _ := NewBlockedCommandMatcher([]string{"curl*", "wget*"})
	b, _ := NewBlockedCommandMatcher([]string{"wget*", "*.sh"})
	empty := EmptyBlockedCommandMatcher()
	var zero BlockedCommandMatcher
	if !a.Join(b).Equal(b.Join(a)) || !a.Join(empty).Equal(a) || !empty.Join(a).Equal(a) || !a.Join(a).Equal(a) {
		t.Fatal("BlockedCommandMatcher.Join 违反交换律/单位元/幂等律")
	}
	if a.Join(zero).IsValid() || zero.Join(a).IsValid() {
		t.Fatal("Join 含无效零值必须失败关闭返回零值")
	}
}

func FuzzBlockedCommandMatcher(f *testing.F) {
	f.Add("*.sh", "curl*", "deploy.sh")
	f.Add("[a-z]?", "rm*", "a1")
	f.Add("", "[unclosed", "cmd")
	f.Add("中文*", "*[0-9]", "中文测试")
	f.Fuzz(func(t *testing.T, p1, p2, text string) {
		verifyFuzzBlockedMatcherPair(t, p1, p2, text)
	})
}

func verifyFuzzBlockedMatcherPair(t *testing.T, p1, p2, text string) {
	t.Helper()
	m, err := NewBlockedCommandMatcher([]string{p1, p2})
	if err != nil {
		if !errors.Is(err, ErrInvalidGlob) || m.IsValid() {
			t.Fatalf("非法模式错误契约违例: err=%v valid=%v", err, m.IsValid())
		}
		return
	}
	mRev, errRev := NewBlockedCommandMatcher([]string{p2, p1})
	if errRev != nil || !m.Equal(mRev) || m.Matches(text) != mRev.Matches(text) {
		t.Fatalf("排列不变性或 Matches 违例: err=%v p1=%q p2=%q text=%q", errRev, p1, p2, text)
	}
	m1, e1 := MatchGlob(p1, text)
	m2, e2 := MatchGlob(p2, text)
	if e1 == nil && e2 == nil && m.Matches(text) != (m1 || m2) {
		t.Fatalf("Matches(%q) 与 MatchGlob 析取不一致", text)
	}
	d1, de1 := m.Digest()
	d2, de2 := mRev.Digest()
	if de1 != nil || de2 != nil || !d1.Equal(d2) {
		t.Fatalf("等价匹配器 Digest 不一致: errs=(%v,%v)", de1, de2)
	}
}
