package codebudget

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestCodeBudgetDocAttach(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(
		t,
		testdata,
		NewAnalyzer(),
		"example.com/docattach",
		"example.com/docattachclean",
	)
}

func TestCodeBudgetDirectiveSpacerExactLines(t *testing.T) {
	src := strings.Join([]string{
		"// Package spacers 测试 //xops 指令注释块中的孤立与多余空白占位行。",
		"package spacers",
		"",
		"//",
		"//xops:opaque",
		"type OrphanLeadingSpacer struct{}",
		"",
		"//xops:opaque",
		"//",
		"//xops:failclosed",
		"type MidSpacer struct{}",
		"",
		"//xops:opaque",
		"//",
		"type TrailingSpacer struct{}",
		"",
		"// ConsecutiveSpacer explains a constraint before directives.",
		"//",
		"//",
		"//xops:opaque",
		"type ConsecutiveSpacer struct{}",
		"",
		"func OrphanParamSpacer(",
		"\t//",
		"\t//xops:borrowed",
		"\tx int,",
		") {",
		"\t_ = x",
		"}",
		"",
	}, "\n")

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "spacers.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	conf := types.Config{Importer: importer.Default()}
	pkg, err := conf.Check("example.com/spacers", fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatalf("types.Config.Check failed: %v", err)
	}
	var got []analysis.Diagnostic
	pass := &analysis.Pass{
		Analyzer:  NewAnalyzer(),
		Fset:      fset,
		Files:     []*ast.File{file},
		Pkg:       pkg,
		TypesInfo: info,
		ReadFile:  func(string) ([]byte, error) { return []byte(src), nil },
		Report:    func(d analysis.Diagnostic) { got = append(got, d) },
	}
	if _, err := run(pass); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	wantLines := []int{4, 9, 14, 19, 24}
	if len(got) != len(wantLines) {
		t.Fatalf("got %d diagnostics (%+v), want %d", len(got), got, len(wantLines))
	}
	for i, wantLine := range wantLines {
		pos := fset.PositionFor(got[i].Pos, false)
		if pos.Line != wantLine || !strings.Contains(got[i].Message, "空白 // 占位行") {
			t.Fatalf("diag[%d] = line %d msg=%q, want line %d spacer diagnostic", i, pos.Line, got[i].Message, wantLine)
		}
	}
}

func TestCountNonCommentLines(t *testing.T) {
	src := strings.Join([]string{
		"// Package sample 测试有效代码行统计（排除纯注释与纯空行）。",
		"package sample",
		"",
		"   \t  ",
		"/*",
		" * pure block line",
		" */",
		"",
		"func f() string {",
		"\tx := `",
		"",
		"// raw string line looks like comment",
		"/* also raw string */",
		"` // trailing comment on code line",
		"\t// pure indented comment",
		"",
		"\t_ = x /* start block",
		"\tmiddle pure block line",
		"\tend block */ + \"\"",
		"\t/* trailing-only",
		"\tblock */",
		"\treturn x",
		"}",
		"",
		"",
	}, "\n")

	want := 11
	if got := countNonCommentLinesFromSource("sample.go", []byte(src)); got != want {
		t.Fatalf("countNonCommentLinesFromSource = %d, want %d", got, want)
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if got := fileLineCountAST(fset, file); got != want {
		t.Fatalf("fileLineCountAST = %d, want %d", got, want)
	}
}

func TestIsExportedCamelIdent(t *testing.T) {
	wantTrue := []string{
		"FooBar",
		"BazQux",
		"NewClient",
		"DialSSH",
		"HTTPServer",
		"AESKey",
		"IPv4Addr",
		"HTTPToHTTPS",
	}
	for _, w := range wantTrue {
		if !isExportedCamelIdent(w) {
			t.Errorf("isExportedCamelIdent(%q) = false, want true", w)
		}
	}

	wantFalse := []string{
		"HTTP", "SSH", "URL", "CLI", "TCP", "EOF", "POSIX",
		"Unix", "Windows", "Linux", "Darwin", "SFTP", "UTF", "JSON", "YAML",
		"AES", "SHA", "RSA", "HMAC", "TLS", "IPv4", "IPv6", "DNS", "PTY", "TTY",
		"ANSI", "CSI", "OSC", "FD", "PID", "UID", "GID", "ACL", "WAL", "DST",
		"CAS", "FIFO", "LIFO", "LRU", "TOCTOU", "ABI", "FFI", "IPC", "MCP",
		"TUI", "SGR", "GC", "OS", "IO", "ID", "OK",
		"URLs", "IDs", "FDs", "ACLs", "UTF8", "SHA256", "Win32",
		"Append", "Compose", "Deprecated", "fooBar", "A", "AB",
	}
	for _, w := range wantFalse {
		if isExportedCamelIdent(w) {
			t.Errorf("isExportedCamelIdent(%q) = true, want false", w)
		}
	}
}
