package codebudget

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestCheckFileCommentMarkers_MultilineBlockExactLines(t *testing.T) {
	src := strings.Join([]string{
		"// Package blk 测试多行块注释内的精确行号归属。",
		"package blk",
		"",
		"/*",
		" * normal header line",
		" * TODO: first block marker",
		" * https://example.com/FIXME:ignored",
		" * FIXME(team): second block marker",
		" * HACK - third block marker",
		" */",
		"func f() {}",
		"",
	}, "\n")

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "blk.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	diags := checkFileCommentMarkers(file)
	type wantDiag struct {
		line   int
		marker string
	}
	want := []wantDiag{
		{line: 6, marker: "TODO"},
		{line: 8, marker: "FIXME"},
		{line: 9, marker: "HACK"},
	}
	if len(diags) != len(want) {
		t.Fatalf("got %d diagnostics (%+v), want %d", len(diags), diags, len(want))
	}
	for i, w := range want {
		pos := fset.Position(diags[i].Pos)
		if pos.Line != w.line || !strings.Contains(diags[i].Msg, w.marker) {
			t.Fatalf("diag[%d] = line %d msg=%q, want line %d containing %q", i, pos.Line, diags[i].Msg, w.line, w.marker)
		}
	}
}

func TestCheckFileCommentMarkers_TrackedTODOAndUntrackedMarkers(t *testing.T) {
	src := strings.Join([]string{
		"// Package tracked verifies `TODO(#<digits>)` allowance and strict rejection of untracked markers.",
		"package tracked",
		"",
		"// TODO(#123): tracked follow-up",
		"// TODO(#42) tracked without colon",
		"// TODO(#7)",
		"// TODO(#99): tracked prefix but TODO: trailing bare marker",
		"// TODO: bare todo rejected",
		"// TODO(#): empty digits rejected",
		"// TODO(#12a): non-digit rejected",
		"// TODO(123): missing hash rejected",
		"// FIXME(#123): fixme still rejected",
		"// HACK(#123): hack still rejected",
		"// XXX(#123): xxx still rejected",
		"/*",
		" * TODO(#456): tracked block todo",
		" * TODO: bare block todo",
		" * FIXME(#456): block fixme rejected",
		" */",
		"func f() {}",
		"",
	}, "\n")

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "tracked.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	diags := checkFileCommentMarkers(file)
	type wantDiag struct {
		line   int
		marker string
	}
	want := []wantDiag{
		{line: 7, marker: "TODO"},
		{line: 8, marker: "TODO"},
		{line: 9, marker: "TODO"},
		{line: 10, marker: "TODO"},
		{line: 11, marker: "TODO"},
		{line: 12, marker: "FIXME"},
		{line: 13, marker: "HACK"},
		{line: 14, marker: "XXX"},
		{line: 17, marker: "TODO"},
		{line: 18, marker: "FIXME"},
	}
	if len(diags) != len(want) {
		t.Fatalf("got %d diagnostics (%+v), want %d", len(diags), diags, len(want))
	}
	for i, w := range want {
		pos := fset.Position(diags[i].Pos)
		if pos.Line != w.line || !strings.Contains(diags[i].Msg, w.marker) {
			t.Fatalf("diag[%d] = line %d msg=%q, want line %d containing %q", i, pos.Line, diags[i].Msg, w.line, w.marker)
		}
	}
}
