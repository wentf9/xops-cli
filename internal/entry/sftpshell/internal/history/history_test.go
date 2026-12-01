package history_test

import (
	"slices"
	"strconv"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
)

func TestRing_DeduplicateSkipSensitiveAndCap500(t *testing.T) {
	defer goleak.VerifyNone(t)

	r := history.New(0, []string{"pwd", "ls -la", "   ", " secret_cmd", "\talso_secret", "pwd"})
	if r.MaxLines() != history.DefaultMaxLines {
		t.Fatalf("MaxLines = %d, want %d", r.MaxLines(), history.DefaultMaxLines)
	}
	want := []string{"ls -la", "pwd"}
	if got := r.Lines(); !slices.Equal(got, want) {
		t.Fatalf("Lines = %v, want %v", got, want)
	}

	// 验证内嵌换行被安全折叠为单行且空格前缀命令跳过。
	r.Add("echo\nhello\r")
	r.Add(" put secret.key /tmp/k")
	if got := r.Lines(); !slices.Equal(got, []string{"ls -la", "pwd", "echo hello"}) {
		t.Fatalf("Add 后 Lines = %v", got)
	}

	// 验证超过 500 条时仅保留最近 500 条。
	big := history.New(history.DefaultMaxLines, nil)
	for i := range 525 {
		big.Add("cmd-" + strconv.Itoa(i))
	}
	if big.Len() != 500 {
		t.Fatalf("Len = %d, want 500", big.Len())
	}
	first, ok := big.At(0)
	if !ok || first != "cmd-25" {
		t.Fatalf("At(0) = (%q, %v), want cmd-25", first, ok)
	}
	last, ok := big.At(499)
	if !ok || last != "cmd-524" {
		t.Fatalf("At(499) = (%q, %v), want cmd-524", last, ok)
	}
	// 防御性拷贝验证。
	cp := big.Lines()
	cp[0] = "mutated"
	if check, _ := big.At(0); check != "cmd-25" {
		t.Fatalf("Lines() 返回切片未做防御性拷贝")
	}
}

func TestRing_ReverseAndPrefixSearch(t *testing.T) {
	defer goleak.VerifyNone(t)

	r := history.New(10, []string{"ls /var/log", "get app.log", "ls /etc", "put app.bin", "get sys.log"})

	idx, line, ok := r.SearchReverse("app", r.Len()-1)
	if !ok || idx != 3 || line != "put app.bin" {
		t.Fatalf("首次反向搜索 = (%d, %q, %v), want (3, put app.bin, true)", idx, line, ok)
	}
	idx, line, ok = r.SearchReverse("app", idx-1)
	if !ok || idx != 1 || line != "get app.log" {
		t.Fatalf("次级反向搜索 = (%d, %q, %v), want (1, get app.log, true)", idx, line, ok)
	}
	if _, _, ok := r.SearchReverse("app", idx-1); ok {
		t.Fatalf("无更早匹配项时应返回 false")
	}

	pIdx, pLine, pOK := r.SearchPrefixReverse("ls ", r.Len()-1)
	if !pOK || pIdx != 2 || pLine != "ls /etc" {
		t.Fatalf("前缀反向搜索 = (%d, %q, %v), want (2, ls /etc, true)", pIdx, pLine, pOK)
	}
	pIdx, pLine, pOK = r.SearchPrefixReverse("ls ", pIdx-1)
	if !pOK || pIdx != 0 || pLine != "ls /var/log" {
		t.Fatalf("二次前缀反向搜索 = (%d, %q, %v), want (0, ls /var/log, true)", pIdx, pLine, pOK)
	}
}
