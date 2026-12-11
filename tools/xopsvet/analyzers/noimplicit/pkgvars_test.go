package noimplicit

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

func buildTestPass(t *testing.T, pkgPath, filename, src string) (*analysis.Pass, *[]string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	pkg, err := (&types.Config{Importer: importer.Default()}).Check(pkgPath, fset, []*ast.File{f}, info)
	if err != nil {
		t.Fatal(err)
	}
	var diags []string
	pass := &analysis.Pass{
		Fset:      fset,
		Files:     []*ast.File{f},
		Pkg:       pkg,
		TypesInfo: info,
		Report: func(d analysis.Diagnostic) {
			diags = append(diags, d.Message)
		},
	}
	return pass, &diags
}

func TestEmbedFSAndOnceValueForbiddenInInternalI18n(t *testing.T) {
	cases := []struct {
		name     string
		pkgPath  string
		filename string
		src      string
	}{
		{
			name:     "embed_fs_in_internal_i18n",
			pkgPath:  vetutil.ModulePrefix + "/internal/i18n",
			filename: "embed_fs.go",
			src: `package i18n
import "embed"
//go:embed locales/*/*.yaml
var localeFiles embed.FS
func touch() { _ = localeFiles }
`,
		},
		{
			name:     "embed_fs_in_internal_i18n_test",
			pkgPath:  vetutil.ModulePrefix + "/internal/i18n",
			filename: "embed_fs_test.go",
			src: `package i18n
import "embed"
//go:embed locales/*/*.yaml
var localeFiles embed.FS
func touch() { _ = localeFiles }
`,
		},
		{
			name:     "once_value_in_internal_i18n",
			pkgPath:  vetutil.ModulePrefix + "/internal/i18n",
			filename: "once_cache.go",
			src: `package i18n
import "sync"
var loadEmbeddedEnglish = sync.OnceValue(func() map[string]string {
	return map[string]string{"k": "v"}
})
func use() map[string]string { return loadEmbeddedEnglish() }
`,
		},
		{
			name:     "once_value_in_subpkg",
			pkgPath:  vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog",
			filename: "cache.go",
			src: `package compiledcatalog
import "sync"
var cached = sync.OnceValue(func() int { return 1 })
func use() int { return cached() }
`,
		},
		{
			name:     "once_value_in_core_domain_i18n",
			pkgPath:  vetutil.ModulePrefix + "/core/domain/i18n",
			filename: "cache.go",
			src: `package i18n
import "sync"
var cached = sync.OnceValue(func() int { return 1 })
func use() int { return cached() }
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pass, diags := buildTestPass(t, tc.pkgPath, tc.filename, tc.src)
			checkPackageDecls(pass, vetutil.ClassifyPass(pass))
			if len(*diags) != 1 || !strings.Contains((*diags)[0], "禁止声明可变包级 var") {
				t.Fatalf("got diagnostics %v, want 1 var declaration violation", *diags)
			}
		})
	}
}

func TestClassifyPassPreventsFakeExternalTestDirBypass(t *testing.T) {
	src := `package fake_test
import "context"
func f(ctx context.Context) any {
	return ctx.Value("k")
}
`
	pass, diags := buildTestPass(t, vetutil.ModulePrefix+"/core/internal/foundation/trace_test", "prod.go", src)
	pkgInfo := vetutil.ClassifyPass(pass)
	if pkgInfo.IsExternalTest {
		t.Fatalf("expected ClassifyPass to treat non-test file in *_test dir as IsExternalTest=false, got %+v", pkgInfo)
	}
	checkContextAndAnonIfaces(pass, pkgInfo)
	if len(*diags) == 0 {
		t.Fatal("expected ctx.Value diagnostic for non-test file in trace_test directory")
	}
}
