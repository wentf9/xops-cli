package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestAllRootKeyConstantsBijection(t *testing.T) {
	declared := scanDeclaredRootMessageIDs(t)
	rootKeys := RootKeys()
	if len(declared) == 0 {
		t.Fatal("AST 未扫描到任何 root MessageID 常量")
	}
	if !slices.IsSorted(rootKeys) {
		t.Fatal("RootKeys() 必须保持严格字典序升序")
	}

	coreSet := buildUniqueRootKeySet(t, "CoreKeys()", domi18n.CoreKeys())
	rootSet := buildUniqueRootKeySet(t, "RootKeys()", rootKeys)
	seen := make(map[domi18n.MessageID]bool, len(declared))
	for _, id := range declared {
		if !id.IsValid() || seen[id] {
			t.Fatalf("声明常量包含非法或重复键: %q", id)
		}
		if coreSet[id] {
			t.Errorf("根模块常量 %q 与 CoreKeys() 冲突", id)
		}
		seen[id] = true
		assertDeclaredRootKeyInCatalog(t, id, rootSet)
	}
	for _, id := range rootKeys {
		if !seen[id] {
			t.Errorf("RootKeys() 存在未在 internal/i18n Go 源码声明的孤儿键 %q", id)
		}
	}
	assertRootKeySliceDefensiveCopies(t)
}

func scanDeclaredRootMessageIDs(t *testing.T) []domi18n.MessageID {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("读取 internal/i18n 目录失败: %v", err)
	}
	fset := token.NewFileSet()
	var ids []domi18n.MessageID
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, 0)
		if parseErr != nil {
			t.Fatalf("解析 %s 失败: %v", name, parseErr)
		}
		ids = append(ids, extractRootFileMessageIDs(t, name, file)...)
	}
	return ids
}

func extractRootFileMessageIDs(t *testing.T, fileName string, file *ast.File) []domi18n.MessageID {
	t.Helper()
	var ids []domi18n.MessageID
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		ids = append(ids, extractRootConstDeclIDs(t, fileName, gen)...)
	}
	return ids
}

func extractRootConstDeclIDs(t *testing.T, fileName string, gen *ast.GenDecl) []domi18n.MessageID {
	t.Helper()
	var ids []domi18n.MessageID
	var curType ast.Expr
	for _, spec := range gen.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		if vs.Type != nil {
			curType = vs.Type
		}
		if !isDomainMessageIDType(curType) {
			continue
		}
		for i, ident := range vs.Names {
			ids = append(ids, parseRootMessageIDConstLit(t, fileName, ident.Name, vs.Values, i))
		}
	}
	return ids
}

func isDomainMessageIDType(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel != nil && sel.Sel.Name == "MessageID"
}

func parseRootMessageIDConstLit(t *testing.T, fileName, constName string, values []ast.Expr, idx int) domi18n.MessageID {
	t.Helper()
	if idx >= len(values) {
		t.Fatalf("%s: 常量 %s 缺少字符串字面量", fileName, constName)
	}
	lit, ok := values[idx].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		t.Fatalf("%s: 常量 %s 必须直接绑定字符串字面量", fileName, constName)
	}
	val, err := strconv.Unquote(lit.Value)
	if err != nil {
		t.Fatalf("%s: 常量 %s 字面量解码失败: %v", fileName, constName, err)
	}
	return domi18n.MessageID(val)
}

func buildUniqueRootKeySet(t *testing.T, label string, keys []domi18n.MessageID) map[domi18n.MessageID]bool {
	t.Helper()
	set := make(map[domi18n.MessageID]bool, len(keys))
	for _, id := range keys {
		if !id.IsValid() || set[id] {
			t.Fatalf("%s 包含非法或重复键: %q", label, id)
		}
		set[id] = true
	}
	return set
}

func assertDeclaredRootKeyInCatalog(t *testing.T, id domi18n.MessageID, rootSet map[domi18n.MessageID]bool) {
	t.Helper()
	if !rootSet[id] {
		t.Errorf("常量 %q 未在 RootKeys()（编译词库 compiledcatalog）中登记", id)
	}
	fb := rootFallback(id)
	if fb == "" {
		t.Errorf("根常量 %q 缺少 rootFallback 规范英文兜底", id)
		return
	}
	ph, err := domi18n.ExtractPlaceholders(fb)
	if err != nil {
		t.Errorf("常量 %q 兜底模板语法非法 %q: %v", id, fb, err)
	}
	if len(ph) > domi18n.MaxMessageParams {
		t.Errorf("常量 %q 占位符数 %d 超过 MaxMessageParams(%d)", id, len(ph), domi18n.MaxMessageParams)
	}
}

func assertRootKeySliceDefensiveCopies(t *testing.T) {
	t.Helper()
	all1 := RootKeys()
	origAll := all1[0]
	all1[0] = KeyStdContextCanceled
	if all2 := RootKeys(); all2[0] != origAll {
		t.Fatalf("RootKeys() 必须返回独立副本: got=%q want=%q", all2[0], origAll)
	}
}
