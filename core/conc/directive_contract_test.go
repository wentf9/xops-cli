package conc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
)

func TestConcDirectiveContracts(t *testing.T) {
	files := parseConcProdFiles(t, "nursery.go", "ctx_mutex.go")
	funcs := collectFuncDirectives(t, files)
	types := collectTypeDirectives(t, files)

	for _, sym := range []string{"RunWait", "RunScoped", "(*CtxMutex).WithLock"} {
		dirs, ok := funcs[sym]
		if !ok {
			t.Fatalf("missing expected function declaration %s", sym)
		}
		if !slices.Contains(dirs, "//xops:syncclosure") {
			t.Fatalf("%s missing //xops:syncclosure directive (got %v)", sym, dirs)
		}
	}

	goDirs, ok := funcs["(*Nursery).Go"]
	if !ok {
		t.Fatal("missing expected method declaration (*Nursery).Go")
	}
	if slices.Contains(goDirs, "//xops:syncclosure") {
		t.Fatalf("(*Nursery).Go must omit //xops:syncclosure (got %v)", goDirs)
	}

	assertTypeDirectives(t, types, "Nursery", "//xops:opaque", "//xops:failclosed")
	assertTypeDirectives(t, types, "CtxMutex", "//xops:opaque", "//xops:failclosed")
	assertTypeDirectives(t, types, "PanicError", "//xops:opaque")
}

func parseConcProdFiles(t *testing.T, names ...string) []*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	out := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("ParseFile(%s) failed: %v", name, err)
		}
		out = append(out, f)
	}
	return out
}

func collectFuncDirectives(t *testing.T, files []*ast.File) map[string][]string {
	t.Helper()
	out := make(map[string][]string)
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil {
				continue
			}
			key := formatFuncKey(fd)
			out[key] = extractDirectives(t, key, fd.Doc)
		}
	}
	return out
}

func collectTypeDirectives(t *testing.T, files []*ast.File) map[string][]string {
	t.Helper()
	out := make(map[string][]string)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			collectGenDeclTypeDirectives(t, gd, out)
		}
	}
	return out
}

func collectGenDeclTypeDirectives(t *testing.T, gd *ast.GenDecl, out map[string][]string) {
	t.Helper()
	for _, spec := range gd.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok || ts.Name == nil {
			continue
		}
		doc := ts.Doc
		if doc == nil && len(gd.Specs) == 1 {
			doc = gd.Doc
		}
		out[ts.Name.Name] = extractDirectives(t, ts.Name.Name, doc)
	}
}

func extractDirectives(t *testing.T, sym string, cg *ast.CommentGroup) []string {
	t.Helper()
	if cg == nil {
		return nil
	}
	var dirs []string
	for _, c := range cg.List {
		trimmed := strings.TrimSpace(c.Text)
		if trimmed == "//" {
			t.Fatalf("%s has empty // spacer line in doc group", sym)
		}
		if strings.HasPrefix(c.Text, "//xops:") {
			dirs = append(dirs, trimmed)
		}
	}
	return dirs
}

func formatFuncKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return formatRecvExpr(fd.Recv.List[0].Type) + "." + fd.Name.Name
}

func formatRecvExpr(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return "(*" + formatRecvExpr(e.X) + ")"
	case *ast.Ident:
		return e.Name
	default:
		return ""
	}
}

func assertTypeDirectives(t *testing.T, got map[string][]string, name string, want ...string) {
	t.Helper()
	dirs, ok := got[name]
	if !ok {
		t.Fatalf("missing expected type declaration %s", name)
	}
	for _, w := range want {
		if !slices.Contains(dirs, w) {
			t.Fatalf("type %s missing %s directive (got %v)", name, w, dirs)
		}
	}
}
