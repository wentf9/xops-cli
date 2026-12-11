package lineedit

import (
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRenderLines_StylerHighlightMutedAndDisabledParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	var st compMenuState
	st.Open(complete.Result{
		Candidates:   []string{"alpha.txt", "文档/", "evil\x1b[31m.bin"},
		ReplaceStart: 3,
		ReplaceEnd:   3,
	}, 3, []rune("ls "), 3)

	footerFn := func(page, totalPages, count int, compact bool) string {
		if compact {
			return fmt.Sprintf("%d/%d · %d", page, totalPages, count)
		}
		return fmt.Sprintf("Page %d/%d (%d items)", page, totalPages, count)
	}

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	colored := st.RenderLines(40, 5, colorSt, footerFn)
	plain := st.RenderLines(40, 5, termstyle.Disabled(), footerFn)
	assertMenuColorAndPlainParity(t, colored, plain, 39)

	tiny := st.RenderLines(2, 2, colorSt, footerFn)
	if len(tiny) == 0 || !strings.HasPrefix(tiny[0], "\x1b[7m>") || termkit.VisibleWidth(tiny[0]) > 1 {
		t.Fatalf("极窄选中格渲染异常: %#v", tiny)
	}
}

func assertMenuColorAndPlainParity(t *testing.T, colored, plain []string, maxCols int) {
	t.Helper()
	if len(colored) != len(plain) || len(colored) < 2 {
		t.Fatalf("彩色与禁用行数失配: colored=%d plain=%d", len(colored), len(plain))
	}
	if !strings.Contains(colored[0], "\x1b[7m> alpha.txt") || !strings.Contains(colored[0], "\x1b[0m") {
		t.Fatalf("选中项应经 RoleHighlight 着色: %q", colored[0])
	}
	if strings.Contains(colored[0], "\x1b[31m") {
		t.Fatalf("未清洗候选项中的注入转义: %q", colored[0])
	}
	footer := colored[len(colored)-1]
	if !strings.HasPrefix(footer, "\x1b[2m") || !strings.HasSuffix(footer, "\x1b[0m") {
		t.Fatalf("页脚应经 RoleMuted 着色: %q", footer)
	}
	for i := range plain {
		if strings.Contains(plain[i], "\x1b[") {
			t.Fatalf("Disabled 第 %d 行泄露 ANSI 序列: %q", i, plain[i])
		}
		if got := termkit.SanitizeDisplay(colored[i]); got != plain[i] {
			t.Fatalf("第 %d 行剥离 SGR 后与禁用态失配: colored=%q plain=%q", i, got, plain[i])
		}
		if w := termkit.VisibleWidth(colored[i]); w > maxCols {
			t.Fatalf("第 %d 行可见宽 %d 超出 %d: %q", i, w, maxCols, colored[i])
		}
	}
}
