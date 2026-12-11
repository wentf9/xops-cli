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
)

func TestAllCoreKeyConstantsBijection(t *testing.T) {
	declared := scanDeclaredCoreMessageIDs(t)
	coreKeys := CoreKeys()
	if len(declared) == 0 {
		t.Fatal("AST 未扫描到任何 core MessageID 常量")
	}
	if !slices.IsSorted(coreKeys) {
		t.Fatal("CoreKeys() 必须保持严格字典序升序")
	}

	coreSet := buildUniqueKeySet(t, "CoreKeys()", coreKeys)
	seen := make(map[MessageID]bool, len(declared))
	for _, id := range declared {
		if !id.IsValid() || seen[id] {
			t.Fatalf("声明常量包含非法或重复键: %q", id)
		}
		seen[id] = true
		assertDeclaredKeyInCatalog(t, id, coreSet)
	}
	for _, id := range coreKeys {
		if !seen[id] {
			t.Errorf("corecatalog.AllKeys() 存在未在 Go 源码声明的孤儿键 %q", id)
		}
	}
	assertCoreKeysDefensiveCopy(t)
}

func scanDeclaredCoreMessageIDs(t *testing.T) []MessageID {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("读取 core/domain/i18n 目录失败: %v", err)
	}
	fset := token.NewFileSet()
	var ids []MessageID
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, 0)
		if parseErr != nil {
			t.Fatalf("解析 %s 失败: %v", name, parseErr)
		}
		ids = append(ids, extractCoreFileMessageIDs(t, name, file)...)
	}
	return ids
}

func extractCoreFileMessageIDs(t *testing.T, fileName string, file *ast.File) []MessageID {
	t.Helper()
	var ids []MessageID
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		ids = append(ids, extractCoreConstDeclIDs(t, fileName, gen)...)
	}
	return ids
}

func extractCoreConstDeclIDs(t *testing.T, fileName string, gen *ast.GenDecl) []MessageID {
	t.Helper()
	var ids []MessageID
	var curType ast.Expr
	for _, spec := range gen.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		if vs.Type != nil {
			curType = vs.Type
		}
		if !isLocalMessageIDType(curType) {
			continue
		}
		for i, ident := range vs.Names {
			if ident.Name == "MessageIDInvalid" {
				continue
			}
			ids = append(ids, parseMessageIDConstLit(t, fileName, ident.Name, vs.Values, i))
		}
	}
	return ids
}

func isLocalMessageIDType(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == "MessageID"
}

func parseMessageIDConstLit(t *testing.T, fileName, constName string, values []ast.Expr, idx int) MessageID {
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
	return MessageID(val)
}

func buildUniqueKeySet(t *testing.T, label string, keys []MessageID) map[MessageID]bool {
	t.Helper()
	set := make(map[MessageID]bool, len(keys))
	for _, id := range keys {
		if !id.IsValid() || set[id] {
			t.Fatalf("%s 包含非法或重复键: %q", label, id)
		}
		set[id] = true
	}
	return set
}

func assertDeclaredKeyInCatalog(t *testing.T, id MessageID, coreSet map[MessageID]bool) {
	t.Helper()
	if !coreSet[id] {
		t.Errorf("常量 %q 未在 corecatalog.AllKeys() 中登记", id)
	}
	fb := CanonicalFallback(id)
	if fb == "" {
		t.Errorf("常量 %q 缺少 CanonicalFallback", id)
		return
	}
	ph, err := ExtractPlaceholders(fb)
	if err != nil {
		t.Errorf("常量 %q 兜底模板语法非法 %q: %v", id, fb, err)
	}
	if len(ph) > MaxMessageParams {
		t.Errorf("常量 %q 占位符数 %d 超过 MaxMessageParams(%d)", id, len(ph), MaxMessageParams)
	}
}

func assertCoreKeysDefensiveCopy(t *testing.T) {
	t.Helper()
	first := CoreKeys()
	orig := first[0]
	first[0] = MessageIDInvalid
	if second := CoreKeys(); second[0] != orig {
		t.Fatalf("CoreKeys() 必须返回独立副本: got=%q want=%q", second[0], orig)
	}
}
