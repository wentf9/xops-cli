package progressui

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateMiddleLabel_EdgeCases(t *testing.T) {
	winLong := "win:C:/Users/wentf/AppData/Local/Temp/xops-ux-test/hello.txt"

	if got := truncateMiddleLabel(winLong, 28); got != "win:C:/Users/.../hello.txt" {
		t.Fatalf("width=28 失配: got=%q want=%q", got, "win:C:/Users/.../hello.txt")
	}
	if got := truncateMiddleLabel(winLong, 22); got != "win:C:/.../hello.txt" {
		t.Fatalf("width=22 失配: got=%q want=%q", got, "win:C:/.../hello.txt")
	}
	if got := truncateMiddleLabel(winLong, 17); got != "win:.../hello.txt" {
		t.Fatalf("width=17 失配: got=%q want=%q", got, "win:.../hello.txt")
	}
	if got := truncateMiddleLabel(winLong, 14); !strings.HasPrefix(got, "win:...") || !strings.HasSuffix(got, ".txt") || stringDisplayWidth(got) > 14 {
		t.Fatalf("width=14 失配: got=%q width=%d", got, stringDisplayWidth(got))
	}

	batchLong := "[ubuntu] /var/log/very/deep/nested/hello.txt"
	if got := truncateMiddleLabel(batchLong, 32); !strings.HasPrefix(got, "[ubuntu] ") || !strings.HasSuffix(got, "/hello.txt") || !strings.Contains(got, "...") || stringDisplayWidth(got) > 32 {
		t.Fatalf("batchLong width=32 失配: got=%q width=%d", got, stringDisplayWidth(got))
	}

	cjkLong := "ubuntu:/tmp/测试目录/子目录/部署报告.tar.gz"
	assertTruncateMiddleCJKBounds(t, cjkLong, 45)
	gotCJK := truncateMiddleLabel(cjkLong, 30)
	if !strings.HasPrefix(gotCJK, "ubuntu:") || !strings.HasSuffix(gotCJK, "部署报告.tar.gz") || !strings.Contains(gotCJK, "...") {
		t.Fatalf("cjk width=30 未保留节点前缀与文件名: got=%q", gotCJK)
	}

	noSlash := "[ubuntu] very_long_archive_snapshot_2026_12_07.tar.gz"
	gotNoSlash := truncateMiddleLabel(noSlash, 28)
	if !strings.HasPrefix(gotNoSlash, "[ubuntu]") || !strings.HasSuffix(gotNoSlash, ".tar.gz") || !strings.Contains(gotNoSlash, "...") || stringDisplayWidth(gotNoSlash) > 28 {
		t.Fatalf("noSlash width=28 失配: got=%q width=%d", gotNoSlash, stringDisplayWidth(gotNoSlash))
	}
}

func assertTruncateMiddleCJKBounds(t *testing.T, label string, maxWidth int) {
	t.Helper()
	for w := 1; w <= maxWidth; w++ {
		got := truncateMiddleLabel(label, w)
		if !utf8.ValidString(got) {
			t.Fatalf("cjk width=%d 非法 UTF-8: %q", w, got)
		}
		if gotW := stringDisplayWidth(got); gotW > w {
			t.Fatalf("cjk width=%d 超出列宽上限: got=%q width=%d", w, got, gotW)
		}
	}
}
