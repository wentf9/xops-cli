package termkit_test

import (
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestTable_CJKAndANSIAlignment(t *testing.T) {
	tbl := termkit.NewTable("别名", "节点 ID", "状态", "标签")
	tbl.AddRow("ubuntu", "wuyue-10.0.0.50-22", "成功", "-")
	tbl.AddRow("核心节点", "node-01", "失败", "prod,web")

	out := tbl.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d:\n%s", len(lines), out)
	}
	for i, line := range lines {
		if strings.HasSuffix(line, " ") {
			t.Errorf("line %d has trailing space: %q", i, line)
		}
	}
	wantCol2Start := termkit.StringWidth("核心节点") + 2
	for i, marker := range []string{"节点 ID", "wuyue-10.0.0.50-22", "node-01"} {
		idx := strings.Index(lines[i], marker)
		if idx < 0 {
			t.Fatalf("line %d missing %q: %q", i, marker, lines[i])
		}
		if col := termkit.StringWidth(lines[i][:idx]); col != wantCol2Start {
			t.Errorf("line %d column 2 starts at display col %d, want %d: %q", i, col, wantCol2Start, lines[i])
		}
	}

	coloredStyle := termstyle.NewStyler(termstyle.ProfileANSI16)
	ctbl := termkit.NewTable("目标", "状态", "耗时").SetStyle(coloredStyle)
	ctbl.AddRow("ubuntu", coloredStyle.Success("成功"), "78ms")
	ctbl.AddRow("win", coloredStyle.Error("失败"), "112ms")
	cLines := strings.Split(strings.TrimSuffix(ctbl.String(), "\n"), "\n")
	if !strings.Contains(cLines[0], "\x1b[2m") {
		t.Fatalf("expected RoleTableHeader dimmed header when color enabled: %q", cLines[0])
	}
	col3Header := termkit.VisibleWidth(cLines[0][:strings.Index(cLines[0], "耗时")])
	col3Row1 := termkit.VisibleWidth(cLines[1][:strings.Index(cLines[1], "78ms")])
	col3Row2 := termkit.VisibleWidth(cLines[2][:strings.Index(cLines[2], "112ms")])
	if col3Header != col3Row1 || col3Row1 != col3Row2 {
		t.Fatalf("ANSI table column 3 misaligned: header=%d row1=%d row2=%d\n%s", col3Header, col3Row1, col3Row2, ctbl.String())
	}

	dtbl := termkit.NewTable("目标", "状态").SetStyle(termstyle.Disabled())
	dtbl.AddRow("ubuntu", "成功")
	if strings.Contains(dtbl.String(), "\x1b[") {
		t.Fatalf("disabled styler table must not emit ANSI: %q", dtbl.String())
	}
}

func TestTable_EmptyAndNoTrailingSpaces(t *testing.T) {
	empty := termkit.NewTable()
	if got := empty.String(); got != "" {
		t.Fatalf("empty table must produce empty string, got %q", got)
	}
	tbl := termkit.NewTable("A", "B").SetIndent("  ")
	tbl.AddRow("x", "")
	if got := tbl.String(); got != "  A  B\n  x\n" {
		t.Fatalf("unexpected indented table output: %q", got)
	}
}
