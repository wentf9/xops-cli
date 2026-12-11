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

	r.Add("echo\nhello\r")
	r.Add(" put secret.key /tmp/k")
	if got := r.Lines(); !slices.Equal(got, []string{"ls -la", "pwd", "echo hello"}) {
		t.Fatalf("Add 后 Lines = %v", got)
	}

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

	fIdx, fLine, fOK := r.SearchPrefixForward("ls ", pIdx+1)
	if !fOK || fIdx != 2 || fLine != "ls /etc" {
		t.Fatalf("前缀正向搜索 = (%d, %q, %v), want (2, ls /etc, true)", fIdx, fLine, fOK)
	}
	if _, _, fOK := r.SearchPrefixForward("ls ", fIdx+1); fOK {
		t.Fatalf("无更新前缀匹配项时应返回 false")
	}
	fIdx, fLine, fOK = r.SearchPrefixForward("ls ", -5)
	if !fOK || fIdx != 0 || fLine != "ls /var/log" {
		t.Fatalf("负下标前缀正向搜索 = (%d, %q, %v), want (0, ls /var/log, true)", fIdx, fLine, fOK)
	}
}

func TestMergeLines_DedupIgnoreSpaceSanitizeAndCap(t *testing.T) {
	defer goleak.VerifyNone(t)

	disk := []string{"ls", "pwd", "cd /var", " secret_disk"}
	pending := []string{" secret_pending", "\ttab_secret", "   ", "pwd", "get a.txt\n\x1b[31m"}
	got := history.MergeLines(disk, pending, 4)
	want := []string{"ls", "cd /var", "pwd", "get a.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("MergeLines = %v, want %v", got, want)
	}

	capped := history.MergeLines([]string{"a", "b", "c"}, []string{"d", "e"}, 3)
	if !slices.Equal(capped, []string{"c", "d", "e"}) {
		t.Fatalf("MergeLines 截断 = %v, want [c d e]", capped)
	}
}

func TestRing_PendingRetryQueueAndMultiSessionMerge(t *testing.T) {
	defer goleak.VerifyNone(t)

	r := history.New(5, []string{"init"})
	if r.QueuePending(" secret_cmd") || r.QueuePending("\tsecret") || r.QueuePending("   ") {
		t.Fatal("ignorespace 或空白行不应进入 pending 队列")
	}
	if len(r.Pending()) != 0 {
		t.Fatalf("期望空 pending，实际=%v", r.Pending())
	}

	if !r.QueuePending("cmd1") || !r.QueuePending("cmd2") {
		t.Fatal("正常命令应进入 pending 队列")
	}
	batch1 := r.TakePending()
	if !slices.Equal(batch1, []string{"cmd1", "cmd2"}) || len(r.Pending()) != 0 {
		t.Fatalf("TakePending 异常: batch1=%v remaining=%v", batch1, r.Pending())
	}
	r.RequeuePending(batch1)
	if !r.QueuePending("cmd3") {
		t.Fatal("cmd3 入队失败")
	}

	diskLatest := []string{"init", "peer_cmd"}
	batch2 := r.TakePending()
	if !slices.Equal(batch2, []string{"cmd1", "cmd2", "cmd3"}) {
		t.Fatalf("重试批次丢失记录: got=%v", batch2)
	}
	merged := history.MergeLines(diskLatest, batch2, r.MaxLines())
	r.SyncFromDisk(merged)

	want := []string{"init", "peer_cmd", "cmd1", "cmd2", "cmd3"}
	if got := r.Lines(); !slices.Equal(got, want) {
		t.Fatalf("SyncFromDisk 后内存历史 = %v, want %v", got, want)
	}
	if len(r.Pending()) != 0 {
		t.Fatalf("合并成功后 pending 应为空，实际=%v", r.Pending())
	}
}
