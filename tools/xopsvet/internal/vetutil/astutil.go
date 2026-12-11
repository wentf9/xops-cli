package vetutil

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/tools/go/analysis"
)

type Diag struct {
	Pos, End token.Pos
	Msg      string
}

type diagLineKey struct {
	file string
	line int
}

func ReportSortedDedup(pass *analysis.Pass, diags []Diag, dedupByLine bool) {
	if pass == nil || len(diags) == 0 {
		return
	}
	slices.SortFunc(diags, func(a, b Diag) int {
		if c := cmp.Compare(a.Pos, b.Pos); c != 0 {
			return c
		}
		if c := cmp.Compare(a.End, b.End); c != 0 {
			return c
		}
		return strings.Compare(a.Msg, b.Msg)
	})
	seenLines := make(map[diagLineKey]bool)
	for i, d := range diags {
		if !d.Pos.IsValid() || (i > 0 && d == diags[i-1]) || (dedupByLine && isDuplicateDiagLine(pass.Fset, d.Pos, seenLines)) {
			continue
		}
		pass.Report(analysis.Diagnostic{Pos: d.Pos, End: d.End, Message: d.Msg})
	}
}

func isDuplicateDiagLine(fset *token.FileSet, pos token.Pos, seen map[diagLineKey]bool) bool {
	if fset == nil {
		return false
	}
	p := fset.PositionFor(pos, false)
	lk := diagLineKey{file: p.Filename, line: p.Line}
	if seen[lk] {
		return true
	}
	seen[lk] = true
	return false
}

func ForEachTypeSpec(pass *analysis.Pass, fn func(*ast.File, *ast.GenDecl, *ast.TypeSpec)) {
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.TYPE {
				visitTypeSpecs(file, gen, fn)
			}
		}
	}
}

func visitTypeSpecs(file *ast.File, gen *ast.GenDecl, fn func(*ast.File, *ast.GenDecl, *ast.TypeSpec)) {
	for _, spec := range gen.Specs {
		if ts, ok := spec.(*ast.TypeSpec); ok {
			fn(file, gen, ts)
		}
	}
}

func ForEachPkgVarSpec(pass *analysis.Pass, skipTests bool, fn func(*ast.GenDecl, *ast.ValueSpec)) {
	for _, file := range pass.Files {
		if skipTests && IsTestFile(pass, file) {
			continue
		}
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.VAR {
				visitValueSpecs(gen, fn)
			}
		}
	}
}

func visitValueSpecs(gen *ast.GenDecl, fn func(*ast.GenDecl, *ast.ValueSpec)) {
	for _, spec := range gen.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			fn(gen, vs)
		}
	}
}

func IdentSliceToExprs(ids []*ast.Ident) []ast.Expr {
	out := make([]ast.Expr, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

func SplitIdentTokens(name string) []string {
	var tokens []string
	for part := range strings.SplitSeq(name, "_") {
		if part != "" {
			tokens = append(tokens, splitCamelWord(part)...)
		}
	}
	return tokens
}

func splitCamelWord(word string) []string {
	runes := []rune(word)
	var out []string
	start := 0
	for i := 1; i < len(runes); i++ {
		if isIdentBoundary(runes, i) {
			out = append(out, strings.ToLower(string(runes[start:i])))
			start = i
		}
	}
	if start < len(runes) {
		out = append(out, strings.ToLower(string(runes[start:])))
	}
	return out
}

func isIdentBoundary(runes []rune, i int) bool {
	prev, cur := runes[i-1], runes[i]
	return unicode.IsDigit(prev) != unicode.IsDigit(cur) ||
		(unicode.IsLower(prev) && unicode.IsUpper(cur)) ||
		(i+1 < len(runes) && unicode.IsUpper(prev) && unicode.IsUpper(cur) && unicode.IsLower(runes[i+1]))
}

func IsNegationToken(tok string) bool {
	return slices.Contains([]string{"not", "no", "never", "without", "non"}, tok)
}

func HasPrecedingNegation(tokens []string, idx int) bool {
	return idx > 0 && IsNegationToken(tokens[idx-1])
}

type SerialTagFlags struct{ HasJSON, HasYAML bool }

func (f SerialTagFlags) Any() bool { return f.HasJSON || f.HasYAML }

func ParseStructFieldTag(f *ast.Field) (reflect.StructTag, bool, error) {
	if f == nil || f.Tag == nil {
		return "", false, nil
	}
	raw, err := strconv.Unquote(f.Tag.Value)
	if err != nil {
		return "", false, err
	}
	return reflect.StructTag(raw), true, nil
}

func StructSerialTags(st *ast.StructType) (SerialTagFlags, error) {
	var flags SerialTagFlags
	if st == nil || st.Fields == nil {
		return flags, nil
	}
	var firstErr error
	for _, f := range st.Fields.List {
		tag, hasTag, err := ParseStructFieldTag(f)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if hasTag {
			addSerialTag(tag, &flags)
		}
	}
	if flags.Any() {
		return flags, nil
	}
	return flags, firstErr
}

func addSerialTag(tag reflect.StructTag, flags *SerialTagFlags) {
	if v, ok := tag.Lookup("json"); ok && v != "-" {
		flags.HasJSON = true
	}
	if v, ok := tag.Lookup("yaml"); ok && v != "-" {
		flags.HasYAML = true
	}
}

func IsTagSkippedForFormat(tag reflect.StructTag, checkJSON, checkYAML bool) bool {
	if !checkJSON && !checkYAML {
		return false
	}
	jv, hasJ := tag.Lookup("json")
	yv, hasY := tag.Lookup("yaml")
	jSkip, ySkip := hasJ && jv == "-", hasY && yv == "-"
	switch {
	case checkJSON && checkYAML:
		return jSkip && ySkip
	case checkYAML:
		return ySkip
	default:
		return jSkip
	}
}

func IsCompileTimePureExpr(info *types.Info, expr ast.Expr) bool {
	if info == nil || expr == nil {
		return false
	}
	e := ast.Unparen(expr)
	if tv, ok := info.Types[e]; ok && tv.Value != nil {
		return true
	}
	switch node := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return isPureConstOrNilIdent(info, node)
	case *ast.CompositeLit:
		return isPureCompositeLit(info, node)
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			lit, ok := ast.Unparen(node.X).(*ast.CompositeLit)
			return ok && isPureCompositeLit(info, lit)
		}
		return (node.Op == token.ADD || node.Op == token.SUB || node.Op == token.NOT || node.Op == token.XOR) && IsCompileTimePureExpr(info, node.X)
	case *ast.CallExpr:
		return isPureConvOrNewExpr(info, node)
	default:
		return false
	}
}

func isPureConstOrNilIdent(info *types.Info, id *ast.Ident) bool {
	if tv, ok := info.Types[id]; ok && tv.Value != nil {
		return true
	}
	obj := info.Uses[id]
	_, isC := obj.(*types.Const)
	_, isN := obj.(*types.Nil)
	return isC || isN
}

func isPureCompositeLit(info *types.Info, lit *ast.CompositeLit) bool {
	t := info.TypeOf(lit)
	isStruct := false
	if t != nil {
		_, isStruct = types.Unalias(t).Underlying().(*types.Struct)
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if (!isStruct && !IsCompileTimePureExpr(info, kv.Key)) || !IsCompileTimePureExpr(info, kv.Value) {
				return false
			}
		} else if !IsCompileTimePureExpr(info, elt) {
			return false
		}
	}
	return true
}

func isPureConvOrNewExpr(info *types.Info, call *ast.CallExpr) bool {
	if len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return false
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Name == "new" {
		if b, isB := info.Uses[id].(*types.Builtin); isB && b.Name() == "new" {
			argTV, ok := info.Types[call.Args[0]]
			return (ok && argTV.IsType()) || IsCompileTimePureExpr(info, call.Args[0])
		}
	}
	tv, ok := info.Types[call.Fun]
	return ok && tv.IsType() && IsCompileTimePureExpr(info, call.Args[0])
}
