package codebudget_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/codebudget"
	"golang.org/x/tools/go/analysis/analysistest"
)

func makeCodeLines(count int) string {
	var b strings.Builder
	for range count {
		b.WriteString("const _ = 0\n")
	}
	return b.String()
}

func makeBlankLines(count int) string {
	return strings.Repeat("\n", count)
}

func makeCommentLines(count int) string {
	var b strings.Builder
	for i := range count {
		fmt.Fprintf(&b, "// note line %d\n", i+1)
	}
	return b.String()
}

func TestCodeBudget(t *testing.T) {
	files := map[string]string{
		"example.com/good/doc.go":      "// Package good 提供合规基线示例。\npackage good\n" + makeCodeLines(799) + makeBlankLines(80),
		"example.com/good/big_spec.go": "package good\n" + makeCodeLines(799) + makeBlankLines(40),
		"example.com/good/good_test.go": "package good\nimport (\n\t\"testing\"\n\t\"time\"\n)\n" +
			"func TestExempt(t *testing.T) { time.Sleep(0) }\n" + makeCodeLines(900),
		"example.com/nodoc/a.go":    "package nodoc // want \"codebudget: 生产包缺少包级文档注释\"\n\nfunc F() {}\n",
		"example.com/emptydoc/a.go": "//\npackage emptydoc // want \"codebudget: 生产包缺少包级文档注释\"\n\nfunc F() {}\n",
		"example.com/nonzh/a.go":    "// Package nonzh is english only.\npackage nonzh\n\nfunc F() {}\n",
		"example.com/badsleep/a.go": strings.Join([]string{
			"// Package badsleep 测试生产代码禁用 time.Sleep。",
			"package badsleep",
			`import "time"`,
			"func f() {",
			"\ttime.Sleep(0) // want \"codebudget: 生产代码禁止调用或引用 time.Sleep\"",
			"\tfn := time.Sleep // want \"codebudget: 生产代码禁止调用或引用 time.Sleep\"",
			"\t_ = fn",
			"}",
			"",
		}, "\n"),
		"example.com/overfile/a.go": "// Package overfile 测试统一 800 行上限拦截逻辑单文件超限。\n" +
			"package overfile // want \"codebudget: 生产文件行数超限（a.go: 801 > 800）\"\n" +
			makeCodeLines(800),
		"example.com/overdecl/a_codec.go": "// Package overdecl 测试统一 800 行上限拦截声明式单文件超限。\n" +
			"package overdecl // want \"codebudget: 生产文件行数超限（a_codec.go: 801 > 800）\"\n" +
			makeCodeLines(800),
		"example.com/overpkg/f1.go": "// Package overpkg 测试默认关闭包级硬拦截时允许超过 3000 行且单文件合规的生产包。\npackage overpkg\n" + makeCodeLines(799),
		"example.com/overpkg/f2.go": "package overpkg\n" + makeCodeLines(799),
		"example.com/overpkg/f3.go": "package overpkg\n" + makeCodeLines(799),
		"example.com/overpkg/f4.go": "package overpkg\n" + makeCodeLines(799),
		"example.com/overpkg/f5.go": "package overpkg\n",
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		codebudget.NewAnalyzer(),
		"example.com/good",
		"example.com/nodoc",
		"example.com/emptydoc",
		"example.com/nonzh",
		"example.com/badsleep",
		"example.com/overfile",
		"example.com/overdecl",
		"example.com/overpkg",
	)
}

func TestCodeBudgetNonCommentLOCAndLongPkgDoc(t *testing.T) {
	ok800WithCommentsAndBlanks := "// Package commentok 测试纯注释行与纯空行均不挤占 800 有效代码行预算。\npackage commentok\n" +
		makeBlankLines(100) +
		"/*\nblock line 1\nblock line 2\nblock line 3\n*/\n" +
		makeCommentLines(24) +
		"func F() int {\n\tx := 1 // inline comment counts as code\n\treturn x\n}\n" +
		makeBlankLines(50) +
		makeCodeLines(795)
	over801WithCommentsAndBlanks := "// Package commentover 测试扣除注释与空行后超过 800 有效代码行仍被严格拦截。\n" +
		"package commentover // want \"codebudget: 生产文件行数超限（over.go: 801 > 800）\"\n" +
		makeBlankLines(120) +
		makeCommentLines(29) +
		"func F() int {\n\tx := 1 /* inline */ + 2\n\treturn x\n}\n" +
		makeCodeLines(796)
	files := map[string]string{
		"example.com/commentok/ok.go": ok800WithCommentsAndBlanks,
		"example.com/commentok/ok_spec.go": "package commentok\n" +
			makeCommentLines(30) + makeBlankLines(100) + makeCodeLines(799),
		"example.com/commentover/over.go": over801WithCommentsAndBlanks,
		"example.com/pkgdoclong/doc.go": strings.Join([]string{
			"// Package pkgdoclong 测试多行包级文档注释不受行数上限拦截。",
			"// line 2",
			"// line 3",
			"// line 4",
			"// line 5",
			"// line 6",
			"package pkgdoclong",
			"",
		}, "\n"),
		"example.com/pkgdocblocklong/doc.go": strings.Join([]string{
			"/*",
			"Package pkgdocblocklong 测试多行块状包级文档注释不受行数上限拦截。",
			"line 3",
			"line 4",
			"line 5",
			"line 6",
			"*/",
			"package pkgdocblocklong",
			"",
		}, "\n"),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		codebudget.NewAnalyzer(),
		"example.com/commentok",
		"example.com/commentover",
		"example.com/pkgdoclong",
		"example.com/pkgdocblocklong",
	)
}

func TestCodeBudgetOptionalPkgCap(t *testing.T) {
	files := map[string]string{
		"example.com/overpkg/f1.go": "// Package overpkg 测试启用 -max-pkg-lines=3000 时拦截超限生产包。\n" +
			"package overpkg // want \"codebudget: 生产包总行数超限（3001 > 3000）\"\n" + makeCodeLines(749),
		"example.com/overpkg/f2.go": "package overpkg\n" + makeCodeLines(749),
		"example.com/overpkg/f3.go": "package overpkg\n" + makeCodeLines(749),
		"example.com/overpkg/f4.go": "package overpkg\n" + makeCodeLines(749),
		"example.com/overpkg/f5.go": "package overpkg\n",
		"example.com/pkgcommentok/f1.go": "// Package pkgcommentok 测试启用包级上限时扣减纯注释行与纯空行。\n" +
			"package pkgcommentok\n" + makeCommentLines(29) + makeBlankLines(100) + makeCodeLines(749),
		"example.com/pkgcommentok/f2.go": "package pkgcommentok\n" + makeCommentLines(30) + makeBlankLines(100) + makeCodeLines(749),
		"example.com/pkgcommentok/f3.go": "package pkgcommentok\n" + makeCommentLines(30) + makeBlankLines(100) + makeCodeLines(749),
		"example.com/pkgcommentok/f4.go": "package pkgcommentok\n" + makeCommentLines(30) + makeBlankLines(100) + makeCodeLines(749),
		"example.com/overpkgcomments/f1.go": "// Package overpkgcomments 测试启用包级上限时扣减纯注释行与纯空行后仍精确拦截超限包。\n" +
			"package overpkgcomments // want \"codebudget: 生产包总行数超限（3001 > 3000）\"\n" +
			makeCommentLines(19) + makeBlankLines(80) + makeCodeLines(749),
		"example.com/overpkgcomments/f2.go": "package overpkgcomments\n" + makeCommentLines(20) + makeBlankLines(80) + makeCodeLines(749),
		"example.com/overpkgcomments/f3.go": "package overpkgcomments\n" + makeCommentLines(20) + makeBlankLines(80) + makeCodeLines(749),
		"example.com/overpkgcomments/f4.go": "package overpkgcomments\n" + makeCommentLines(20) + makeBlankLines(80) + makeCodeLines(749),
		"example.com/overpkgcomments/f5.go": "package overpkgcomments\n" + makeBlankLines(50),
		"example.com/genpkgok/doc.go":       "// Package genpkgok 测试生成文件不挤占包级行数预算。\npackage genpkgok\n" + makeCodeLines(10),
		"example.com/genpkgok/table_gen.go": "// Code generated by i18n-gen. DO NOT EDIT.\n\npackage genpkgok\n" + makeCodeLines(3500),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analyzer := codebudget.NewAnalyzer()
	if err := analyzer.Flags.Set("max-pkg-lines", "3000"); err != nil {
		t.Fatalf("Flags.Set(max-pkg-lines) failed: %v", err)
	}

	analysistest.Run(
		t,
		dir,
		analyzer,
		"example.com/overpkg",
		"example.com/pkgcommentok",
		"example.com/overpkgcomments",
		"example.com/genpkgok",
	)
}

func TestCodeBudgetGeneratedFiles(t *testing.T) {
	files := map[string]string{
		"example.com/genonly/catalog_gen.go": "// Code generated by i18n-gen. DO NOT EDIT.\n\npackage genonly\n" +
			makeCodeLines(900),
		"example.com/genlonghdr/gen.go": strings.Join([]string{
			"// Code generated by protoc-gen-go. DO NOT EDIT.",
			"// versions:",
			"//   protoc-gen-go v1.0.0",
			"//   protoc        v5.0.0",
			"// source: sample.proto",
			"package genlonghdr",
			"",
		}, "\n") + makeCodeLines(850),
		"example.com/genmixed/doc.go":       "// Package genmixed 测试手写包文档与生成文件共存。\npackage genmixed\n",
		"example.com/genmixed/table_gen.go": "// Code generated by gen. DO NOT EDIT.\n\npackage genmixed\n" + makeCodeLines(900),
		"example.com/genmixednodoc/table_gen.go": "// Code generated by gen (含中文说明). DO NOT EDIT.\npackage genmixednodoc\n" +
			makeCodeLines(900),
		"example.com/genmixednodoc/hand.go": "package genmixednodoc // want \"codebudget: 生产包缺少包级文档注释\"\n\nfunc F() {}\n",
		"example.com/geninvalidhdr/fake_gen.go": "// Code generated by script without sentinel.\n" +
			"// Package geninvalidhdr 测试伪生成头不得豁免 800 行上限。\n" +
			"package geninvalidhdr // want \"codebudget: 生产文件行数超限（fake_gen.go: 801 > 800）\"\n" +
			makeCodeLines(800),
		"example.com/genafterpkg/late_gen.go": "// Package genafterpkg 测试位于 package 后的生成标记不满足 ast.IsGenerated。\n" +
			"package genafterpkg // want \"codebudget: 生产文件行数超限（late_gen.go: 801 > 800）\"\n" +
			"// Code generated by script. DO NOT EDIT.\n" +
			makeCodeLines(800),
		"example.com/gensleep/sleep_gen.go": strings.Join([]string{
			"// Code generated by gen. DO NOT EDIT.",
			"",
			"package gensleep",
			`import "time"`,
			"func f() {",
			"\ttime.Sleep(0) // want \"codebudget: 生产代码禁止调用或引用 time.Sleep\"",
			"}",
			"",
		}, "\n"),
		"example.com/genmarker/todo_gen.go": strings.Join([]string{
			"// Code generated by gen. DO NOT EDIT.",
			"",
			"package genmarker",
			"// TODO: generated marker still forbidden // want \"codebudget: 禁止残留 TODO 注释标记\"",
			"func f() {}",
			"",
		}, "\n"),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		codebudget.NewAnalyzer(),
		"example.com/genonly",
		"example.com/genlonghdr",
		"example.com/genmixed",
		"example.com/genmixednodoc",
		"example.com/geninvalidhdr",
		"example.com/genafterpkg",
		"example.com/gensleep",
		"example.com/genmarker",
	)
}

func TestCodeBudgetCommentMarkers(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(
		t,
		testdata,
		codebudget.NewAnalyzer(),
		"example.com/markers",
		"example.com/cleanmarkers",
	)
}
