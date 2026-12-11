// Package codebudget 检查生产 LOC 预算、包级文档注释、零 time.Sleep 与待办注释标记。
package codebudget

import (
	"fmt"
	"go/ast"
	"go/scanner"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const maxProdFileLines = 800

func NewAnalyzer() *analysis.Analyzer {
	maxPkgLines := 0
	a := &analysis.Analyzer{
		Name: "codebudget",
		Doc: "检查生产单文件有效代码行上限（800，扣减纯注释与纯空行，豁免 ast.IsGenerated 生成文件）、" +
			"可选生产包有效代码总行数上限（-max-pkg-lines，默认 0 关闭）、生产包包级文档注释完整性、" +
			"指令与文档注释附着规范、生产代码零 time.Sleep 约束及全仓 Go 源码未追踪 TODO 与 FIXME/HACK/XXX 注释标记",
		Run: func(pass *analysis.Pass) (any, error) {
			return runWithMaxPkgLines(pass, maxPkgLines)
		},
	}
	a.Flags.IntVar(&maxPkgLines, "max-pkg-lines", 0, "可选生产包有效代码总行数上限（0 表示关闭包级硬拦截）")
	return a
}

func run(pass *analysis.Pass) (any, error) {
	return runWithMaxPkgLines(pass, 0)
}

type prodBudgetState struct {
	firstProd  *ast.File
	totalLines int
	hasPkgDoc  bool
}

func runWithMaxPkgLines(pass *analysis.Pass, maxPkgLines int) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) {
		return nil, nil
	}
	isExtTest := vetutil.ClassifyPass(pass).IsExternalTest
	pkgSyms := collectPackageSymbols(pass)
	var diags []vetutil.Diag
	var st prodBudgetState
	for _, file := range pass.Files {
		isGen := ast.IsGenerated(file)
		diags = append(diags, checkFileCommentMarkers(file)...)
		if !isGen {
			diags = append(diags, checkFileDocAttach(pass, file, pkgSyms)...)
		}
		if isExtTest || vetutil.IsTestFile(pass, file) {
			continue
		}
		diags = append(diags, inspectProdFile(pass, file, isGen, &st)...)
	}
	diags = appendPkgBudgetDiags(diags, st.firstProd, st.totalLines, maxPkgLines, st.hasPkgDoc)
	vetutil.ReportSortedDedup(pass, diags, false)
	return nil, nil
}

func inspectProdFile(pass *analysis.Pass, file *ast.File, isGen bool, st *prodBudgetState) []vetutil.Diag {
	diags := checkFileTimeSleep(pass, file)
	if isGen {
		return diags
	}
	if st.firstProd == nil {
		st.firstProd = file
	}
	lc := fileCodeLineCount(pass, file)
	st.totalLines += lc
	if d, exceeded := checkFileLineLimit(pass.Fset, file, lc); exceeded {
		diags = append(diags, d)
	}
	if file.Doc != nil && strings.TrimSpace(file.Doc.Text()) != "" {
		st.hasPkgDoc = true
	}
	return diags
}

func appendPkgBudgetDiags(diags []vetutil.Diag, firstProd *ast.File, totalLines, maxPkgLines int, hasPkgDoc bool) []vetutil.Diag {
	if firstProd == nil {
		return diags
	}
	if maxPkgLines > 0 && totalLines > maxPkgLines {
		diags = append(diags, vetutil.Diag{
			Pos: firstProd.Package,
			End: firstProd.Package,
			Msg: fmt.Sprintf("codebudget: 生产包总行数超限（%d > %d），请按职责拆包", totalLines, maxPkgLines),
		})
	}
	if !hasPkgDoc {
		diags = append(diags, vetutil.Diag{
			Pos: firstProd.Package,
			End: firstProd.Package,
			Msg: "codebudget: 生产包缺少包级文档注释（// Package ...）",
		})
	}
	return diags
}

func checkFileLineLimit(fset *token.FileSet, file *ast.File, lines int) (vetutil.Diag, bool) {
	if lines <= maxProdFileLines {
		return vetutil.Diag{}, false
	}
	tf := fset.File(file.Pos())
	name := ""
	if tf != nil {
		name = filepath.Base(tf.Name())
	}
	return vetutil.Diag{
		Pos: file.Package,
		End: file.Package,
		Msg: fmt.Sprintf("codebudget: 生产文件行数超限（%s: %d > %d），请拆分模块", name, lines, maxProdFileLines),
	}, true
}

func fileCodeLineCount(pass *analysis.Pass, file *ast.File) int {
	if pass == nil || pass.Fset == nil || file == nil {
		return 0
	}
	tf := pass.Fset.File(file.Pos())
	if tf == nil {
		return 0
	}
	if pass.ReadFile != nil && tf.Name() != "" {
		if src, err := pass.ReadFile(tf.Name()); err == nil {
			return countNonCommentLinesFromSource(tf.Name(), src)
		}
	}
	return fileLineCountAST(pass.Fset, file)
}

func countNonCommentLinesFromSource(name string, src []byte) int {
	fset := token.NewFileSet()
	tf := fset.AddFile(name, fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(tf, src, nil, 0)
	codeLines := make(map[int]bool)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.SEMICOLON && lit == "\n" {
			continue
		}
		startLine := fset.PositionFor(pos, false).Line
		endLine := startLine + strings.Count(lit, "\n")
		markLineRange(codeLines, startLine, endLine)
	}
	return len(codeLines)
}

func fileLineCountAST(fset *token.FileSet, file *ast.File) int {
	if fset == nil || file == nil {
		return 0
	}
	return len(collectASTCodeLines(fset, file))
}

func collectASTCodeLines(fset *token.FileSet, file *ast.File) map[int]bool {
	codeLines := make(map[int]bool)
	if file.Package.IsValid() {
		codeLines[fset.PositionFor(file.Package, false).Line] = true
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case nil, *ast.File:
			return true
		case *ast.CommentGroup, *ast.Comment:
			return false
		case *ast.EmptyStmt:
			if !node.Implicit && node.Pos().IsValid() {
				codeLines[fset.PositionFor(node.Pos(), false).Line] = true
			}
			return false
		case *ast.BasicLit:
			if node.Pos().IsValid() && node.End() > node.Pos() {
				markLineRange(
					codeLines,
					fset.PositionFor(node.Pos(), false).Line,
					fset.PositionFor(node.End()-1, false).Line,
				)
			}
			return false
		default:
			markNodeEndpoints(fset, codeLines, node)
			return true
		}
	})
	return codeLines
}

func markNodeEndpoints(fset *token.FileSet, codeLines map[int]bool, node ast.Node) {
	if node.Pos().IsValid() {
		codeLines[fset.PositionFor(node.Pos(), false).Line] = true
	}
	if node.End() > node.Pos() {
		codeLines[fset.PositionFor(node.End()-1, false).Line] = true
	}
}

func markLineRange(dst map[int]bool, startLine, endLine int) {
	for line := startLine; line <= endLine; line++ {
		dst[line] = true
	}
}

func checkFileTimeSleep(pass *analysis.Pass, file *ast.File) []vetutil.Diag {
	if pass.TypesInfo == nil {
		return nil
	}
	var diags []vetutil.Diag
	ast.Inspect(file, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		fn, ok := pass.TypesInfo.Uses[ident].(*types.Func)
		if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "time" || fn.Name() != "Sleep" {
			return true
		}
		diags = append(diags, vetutil.Diag{
			Pos: ident.Pos(),
			End: ident.End(),
			Msg: "codebudget: 生产代码禁止调用或引用 time.Sleep，请改用可注入 ports.Clock 或可取消定时器",
		})
		return true
	})
	return diags
}
