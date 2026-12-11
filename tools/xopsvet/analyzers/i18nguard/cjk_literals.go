package i18nguard

import (
	"go/ast"
	"go/token"
	"strconv"
	"unicode"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const compiledCatalogPkgPath = vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog"

func checkCJKLiterals(pass *analysis.Pass) {
	inCompiledCatalog := pass != nil && pass.Pkg != nil && isCompiledCatalogPkgPath(pass.Pkg.Path())
	for _, file := range pass.Files {
		if vetutil.IsTestFile(pass, file) {
			continue
		}
		checkFileCJKLiterals(pass, file, inCompiledCatalog && ast.IsGenerated(file))
	}
}

func checkFileCJKLiterals(pass *analysis.Pass, file *ast.File, exemptStrings bool) {
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || (lit.Kind != token.STRING && lit.Kind != token.CHAR) {
			return true
		}
		if exemptStrings && lit.Kind == token.STRING {
			return true
		}
		checkCJKLit(pass, lit)
		return true
	})
}

func isCompiledCatalogPkgPath(pkgPath string) bool {
	return pkgPath == compiledCatalogPkgPath ||
		pkgPath == compiledCatalogPkgPath+" ["+compiledCatalogPkgPath+".test]"
}

func checkCJKLit(pass *analysis.Pass, lit *ast.BasicLit) {
	decoded := lit.Value
	if unquoted, err := strconv.Unquote(lit.Value); err == nil {
		decoded = unquoted
	}
	if containsForbiddenCJKRune(decoded) {
		pass.ReportRangef(lit, "i18nguard: 禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量，请迁入词库并通过 MessageID 引用")
	}
}

func containsForbiddenCJKRune(s string) bool {
	for _, r := range s {
		if isForbiddenCJKRune(r) {
			return true
		}
	}
	return false
}

func isForbiddenCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		(r >= 0x3000 && r <= 0x303F) ||
		(r >= 0xFF00 && r <= 0xFFEF)
}
