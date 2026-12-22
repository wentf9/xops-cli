package main

import (
	jsonv2 "encoding/json/v2"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/i18n"
)

func parseRepoGoFile(t *testing.T, parts ...string) *ast.File {
	t.Helper()
	p := filepath.Join(append([]string{"..", ".."}, parts...)...)
	file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
	if err != nil {
		t.Fatalf("解析源码失败 %v: %v", parts, err)
	}
	return file
}

func mustUnquoteLit(t *testing.T, bl *ast.BasicLit) string {
	t.Helper()
	v, err := strconv.Unquote(bl.Value)
	if err != nil {
		t.Fatalf("解析字符串字面量失败 %q: %v", bl.Value, err)
	}
	return v
}

func asStringLit(expr ast.Expr) (*ast.BasicLit, bool) {
	bl, ok := expr.(*ast.BasicLit)
	return bl, ok && bl.Kind == token.STRING
}

func extractStructJSONTags(t *testing.T, file *ast.File, structName string) []string {
	t.Helper()
	var out []string
	for _, f := range findStructType(t, file, structName).Fields.List {
		if f.Tag == nil {
			continue
		}
		if key, ok := parseStructTagKey(mustUnquoteLit(t, f.Tag), "json"); ok {
			out = append(out, key)
		}
	}
	return sortedUniqueStrings(out)
}

func extractExportedStructFields(t *testing.T, file *ast.File, structName string) []string {
	t.Helper()
	var out []string
	for _, f := range findStructType(t, file, structName).Fields.List {
		for _, name := range f.Names {
			if name.IsExported() {
				out = append(out, name.Name)
			}
		}
	}
	return sortedUniqueStrings(out)
}

func findStructType(t *testing.T, file *ast.File, structName string) *ast.StructType {
	t.Helper()
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			if ts, okTS := spec.(*ast.TypeSpec); okTS && ts.Name.Name == structName {
				return ts.Type.(*ast.StructType)
			}
		}
	}
	t.Fatalf("未找到结构体声明 %s", structName)
	return nil
}

func parseStructTagKey(rawTag, tagName string) (string, bool) {
	_, rest, ok := strings.Cut(rawTag, tagName+`:"`)
	if !ok {
		return "", false
	}
	val, _, ok := strings.Cut(rest, `"`)
	key, _, _ := strings.Cut(val, ",")
	return key, ok && key != "" && key != "-"
}

func findFuncDecl(t *testing.T, file *ast.File, funcName string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == funcName {
			return fn
		}
	}
	t.Fatalf("未找到函数声明 %s", funcName)
	return nil
}

func extractReturnedStringSlice(t *testing.T, file *ast.File, funcName string) []string {
	t.Helper()
	var lits []*ast.CompositeLit
	ast.Inspect(findFuncDecl(t, file, funcName).Body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			if at, okArr := lit.Type.(*ast.ArrayType); okArr && at.Len == nil {
				if id, okID := at.Elt.(*ast.Ident); okID && id.Name == "string" {
					lits = append(lits, lit)
					return false
				}
			}
		}
		return true
	})
	var out []string
	for _, lit := range lits {
		out = append(out, extractStringSliceElems(t, lit)...)
	}
	return sortedUniqueStrings(out)
}

func extractStringSliceElems(t *testing.T, lit *ast.CompositeLit) []string {
	t.Helper()
	out := make([]string, 0, len(lit.Elts))
	for _, elt := range lit.Elts {
		if bl, ok := asStringLit(elt); ok {
			out = append(out, mustUnquoteLit(t, bl))
		}
	}
	return out
}

func extractMapLiteralKeys(t *testing.T, lit *ast.CompositeLit) []string {
	t.Helper()
	out := make([]string, 0, len(lit.Elts))
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if bl, okS := asStringLit(kv.Key); okS {
				out = append(out, mustUnquoteLit(t, bl))
			}
		}
	}
	return sortedUniqueStrings(out)
}

func findMapKeyValue(t *testing.T, lit *ast.CompositeLit, wantKey string) ast.Expr {
	t.Helper()
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if bl, okS := asStringLit(kv.Key); okS && mustUnquoteLit(t, bl) == wantKey {
				return kv.Value
			}
		}
	}
	t.Fatalf("map 字面量缺失键 %q", wantKey)
	return nil
}

func sortedUniqueStrings(items []string) []string {
	cp := slices.Clone(items)
	slices.Sort(cp)
	return slices.Compact(cp)
}

func assertStringSetEqual(t *testing.T, label string, got, want []string) {
	t.Helper()
	g, w := sortedUniqueStrings(got), sortedUniqueStrings(want)
	if !slices.Equal(g, w) {
		t.Fatalf("%s 键集合双射失配:\n  got =%v\n  want=%v", label, g, w)
	}
}

type actionSpecAST struct{ required, allowed []string }

func extractPlaybookCodecActionSpecs(t *testing.T, validateFile *ast.File) map[string]actionSpecAST {
	t.Helper()
	var clauses []*ast.CaseClause
	ast.Inspect(findFuncDecl(t, validateFile, "variantSpecFor").Body, func(n ast.Node) bool {
		if cc, ok := n.(*ast.CaseClause); ok && len(cc.List) == 1 {
			clauses = append(clauses, cc)
			return false
		}
		return true
	})
	specs := make(map[string]actionSpecAST, len(clauses))
	for _, cc := range clauses {
		if bl, ok := asStringLit(cc.List[0]); ok {
			specs[mustUnquoteLit(t, bl)] = extractActionVariantStructLit(t, cc.Body)
		}
	}
	return specs
}

func extractActionVariantStructLit(t *testing.T, body []ast.Stmt) actionSpecAST {
	t.Helper()
	var out actionSpecAST
	for _, stmt := range body {
		if ret, ok := stmt.(*ast.ReturnStmt); ok && len(ret.Results) > 0 {
			if lit, okLit := ret.Results[0].(*ast.CompositeLit); okLit {
				applyActionVariantFields(t, lit, &out)
			}
		}
	}
	return out
}

func applyActionVariantFields(t *testing.T, lit *ast.CompositeLit, out *actionSpecAST) {
	t.Helper()
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, okID := kv.Key.(*ast.Ident)
		sl, okSL := kv.Value.(*ast.CompositeLit)
		if !okID || !okSL {
			continue
		}
		switch id.Name {
		case "required":
			out.required = sortedUniqueStrings(extractStringSliceElems(t, sl))
		case "allowed":
			out.allowed = sortedUniqueStrings(extractStringSliceElems(t, sl))
		}
	}
}

func extractSchemaLocalMapLits(t *testing.T, fn *ast.FuncDecl) (locals map[string]*ast.CompositeLit, retMap *ast.CompositeLit) {
	t.Helper()
	locals = make(map[string]*ast.CompositeLit)
	for _, stmt := range fn.Body.List {
		if name, lit, ok := singleAssignCompositeLit(stmt); ok {
			locals[name] = lit
		} else if lit, ok := singleReturnCompositeLit(stmt); ok {
			retMap = lit
		}
	}
	if retMap == nil {
		t.Fatalf("PlaybookJSONSchema 未返回顶层 map 字面量")
	}
	return locals, retMap
}

func singleAssignCompositeLit(stmt ast.Stmt) (string, *ast.CompositeLit, bool) {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return "", nil, false
	}
	id, okID := as.Lhs[0].(*ast.Ident)
	lit, okLit := as.Rhs[0].(*ast.CompositeLit)
	if !okID || !okLit {
		return "", nil, false
	}
	return id.Name, lit, true
}

func singleReturnCompositeLit(stmt ast.Stmt) (*ast.CompositeLit, bool) {
	if ret, ok := stmt.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
		lit, okLit := ret.Results[0].(*ast.CompositeLit)
		return lit, okLit
	}
	return nil, false
}

func extractSchemaActionSpec(t *testing.T, actionMap *ast.CompositeLit, execPropKeys []string) actionSpecAST {
	t.Helper()
	var reqNoKind []string
	for _, r := range extractStringSliceElems(t, findMapKeyValue(t, actionMap, "required").(*ast.CompositeLit)) {
		if r != "kind" {
			reqNoKind = append(reqNoKind, r)
		}
	}
	var propKeys []string
	switch e := findMapKeyValue(t, actionMap, "properties").(type) {
	case *ast.CompositeLit:
		propKeys = extractMapLiteralKeys(t, e)
	case *ast.CallExpr:
		propKeys = append(propKeys, execPropKeys...)
		if len(e.Args) >= 2 {
			propKeys = append(propKeys, extractMapLiteralKeys(t, e.Args[1].(*ast.CompositeLit))...)
		}
	default:
		t.Fatalf("无法解析 action properties 表达式: %T", e)
	}
	return actionSpecAST{required: sortedUniqueStrings(reqNoKind), allowed: sortedUniqueStrings(propKeys)}
}

func TestSchemaCodecBijection_PlaybookDomainCodecAndSchema(t *testing.T) {
	domainCodec := parseRepoGoFile(t, "core", "domain", "playbook", "playbook_codec.go")
	domainSettings := parseRepoGoFile(t, "core", "domain", "playbook", "settings.go")
	pbValidate := parseRepoGoFile(t, "internal", "playbookcodec", "validate.go")
	pbSchema := parseRepoGoFile(t, "internal", "entry", "cli", "cmdops", "internal", "opsfmt", "playbook_schema_spec.go")

	domTop := extractStructJSONTags(t, domainCodec, "playbookWire")
	domTarget := extractStructJSONTags(t, domainCodec, "targetSelectorWire")
	domSettings := extractStructJSONTags(t, domainSettings, "playbookSettingsWire")
	domStep := extractStructJSONTags(t, domainCodec, "stepWire")
	domAction := extractStructJSONTags(t, domainCodec, "stepActionWire")

	assertStringSetEqual(t, "playbook top-level (domain vs playbookcodec)", extractReturnedStringSlice(t, pbValidate, "topLevelAllowedKeys"), domTop)
	assertStringSetEqual(t, "target (domain vs playbookcodec)", extractReturnedStringSlice(t, pbValidate, "targetAllowedKeys"), domTarget)
	assertStringSetEqual(t, "settings (domain vs playbookcodec)", extractReturnedStringSlice(t, pbValidate, "settingsAllowedKeys"), domSettings)
	assertStringSetEqual(t, "step (domain vs playbookcodec)", extractReturnedStringSlice(t, pbValidate, "stepAllowedKeys"), domStep)

	locals, rootSchema := extractSchemaLocalMapLits(t, findFuncDecl(t, pbSchema, "PlaybookJSONSchema"))
	assertStringSetEqual(t, "symlink_policy enum (playbookcodec vs schema)",
		extractStringSliceElems(t, locals["symlinkEnum"]), extractReturnedStringSlice(t, pbValidate, "symlinkAllowedValues"))

	schemaTop := extractMapLiteralKeys(t, findMapKeyValue(t, rootSchema, "properties").(*ast.CompositeLit))
	assertStringSetEqual(t, "playbook top-level (schema+digest vs domain)", append(schemaTop, "digest"), domTop)

	defs := findMapKeyValue(t, rootSchema, "$defs").(*ast.CompositeLit)
	for _, pair := range []struct {
		defName string
		want    []string
	}{
		{"target_selector", domTarget}, {"playbook_settings", domSettings}, {"step", domStep},
	} {
		defMap := findMapKeyValue(t, defs, pair.defName).(*ast.CompositeLit)
		assertStringSetEqual(t, "schema $defs."+pair.defName,
			extractMapLiteralKeys(t, findMapKeyValue(t, defMap, "properties").(*ast.CompositeLit)), pair.want)
	}

	valActions := extractPlaybookCodecActionSpecs(t, pbValidate)
	execPropKeys := extractMapLiteralKeys(t, locals["execProps"])
	var allActionKeys []string
	for _, pair := range [][2]string{
		{"shell", "shellAction"}, {"script", "scriptAction"},
		{"copy", "copyAction"}, {"template", "templateAction"}, {"ensure", "ensureAction"},
	} {
		gotSchema := extractSchemaActionSpec(t, locals[pair[1]], execPropKeys)
		wantVal, ok := valActions[pair[0]]
		if !ok {
			t.Fatalf("playbookcodec 缺失 action 变体 %q", pair[0])
		}
		assertStringSetEqual(t, "action."+pair[0]+".allowed (schema vs playbookcodec)", gotSchema.allowed, wantVal.allowed)
		assertStringSetEqual(t, "action."+pair[0]+".required (schema vs playbookcodec)", gotSchema.required, wantVal.required)
		allActionKeys = append(allActionKeys, wantVal.allowed...)
	}
	assertStringSetEqual(t, "stepActionWire union vs domain tags", allActionKeys, domAction)
}

func TestSchemaCodecBijection_CSVSchemaAndImporter(t *testing.T) {
	columnsFile := parseRepoGoFile(t, "internal", "host", "store", "tablecodec", "columns.go")
	schemaFile := parseRepoGoFile(t, "internal", "entry", "cli", "cmdasset", "internal", "assetconfig", "schema_spec.go")

	colKeys := extractSelectorNamesWithPrefix(findFuncDecl(t, columnsFile, "columnSpecs").Body, "KeyHostStoreTableAlias")
	schemaKeys := extractSelectorNamesWithPrefix(findFuncDecl(t, schemaFile, "tableColumnSpecs").Body, "KeyHostStoreTableAlias")
	assertStringSetEqual(t, "csv/xlsx column alias keys (tablecodec/columns vs schema_spec)", colKeys, schemaKeys)

	assertCallsHelper(t, findFuncDecl(t, columnsFile, "controlledPasswordColumns").Body, "TableForbiddenPasswordColumns")
	assertCallsHelper(t, findFuncDecl(t, columnsFile, "alwaysForbiddenSecretColumns").Body, "TableForbiddenAlwaysColumns")
	assertCallsHelper(t, findFuncDecl(t, schemaFile, "ConfigCSVSchemaDescriptor").Body, "TableAllForbiddenColumns")
	assertCallsHelper(t, findFuncDecl(t, schemaFile, "ConfigXLSXSchemaDescriptor").Body, "TableAllForbiddenColumns")

	pwForbidden := sortedUniqueStrings(i18n.TableForbiddenPasswordColumns())
	alwaysForbidden := sortedUniqueStrings(i18n.TableForbiddenAlwaysColumns())
	if len(pwForbidden) == 0 || len(alwaysForbidden) == 0 {
		t.Fatalf("forbidden column sets must be non-empty: pw=%v always=%v", pwForbidden, alwaysForbidden)
	}
	for _, col := range pwForbidden {
		if slices.Contains(alwaysForbidden, col) {
			t.Fatalf("forbidden column %q duplicated in both password and always sets", col)
		}
	}
	var schema csvSchemaJSON
	if err := jsonv2.Unmarshal(runConfigSchemaJSON(t, "csv"), &schema); err != nil {
		t.Fatalf("unmarshal csv schema json: %v", err)
	}
	wantForbidden := sortedUniqueStrings(append(slices.Clone(pwForbidden), alwaysForbidden...))
	assertStringSetEqual(t, "csv forbidden_columns (schema_spec vs tablecodec)", schema.ForbiddenColumns, wantForbidden)
	if len(schema.Columns) != len(colKeys) {
		t.Fatalf("schema_spec columns len=%d, want %d", len(schema.Columns), len(colKeys))
	}
	var unionAll []string
	for _, col := range schema.Columns {
		unionAll = append(unionAll, col.Name)
		unionAll = append(unionAll, col.Aliases...)
	}
	unionAll = append(unionAll, wantForbidden...)
	assertStringSetEqual(t, "i18n.TableAllKnownHeaderNames vs schema columns+forbidden",
		i18n.TableAllKnownHeaderNames(), unionAll)
}

func assertCallsHelper(t *testing.T, body *ast.BlockStmt, wantSel string) {
	t.Helper()
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == wantSel {
			found = true
			return false
		}
		return true
	})
	if !found {
		t.Fatalf("expected call/reference to %s", wantSel)
	}
}

func extractSelectorNamesWithPrefix(body *ast.BlockStmt, prefix string) []string {
	var names []string
	ast.Inspect(body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, prefix) {
			names = append(names, sel.Sel.Name)
		}
		return true
	})
	return sortedUniqueStrings(names)
}

func TestSchemaCodecBijection_MCPStartRequestAllFieldsConsumed(t *testing.T) {
	wantFields := extractExportedStructFields(t, parseRepoGoFile(t, "internal", "entry", "cli", "clikit", "subentry_hooks.go"), "MCPStartRequest")
	consumed := make(map[string]bool)
	for _, parts := range [][]string{
		{"cmd", "xops", "hooks.go"},
		{"cmd", "xops", "wire_mcp.go"},
		{"cmd", "xops", "wire_mcp_vault_unlock.go"},
	} {
		collectMCPStartRequestSelectors(parseRepoGoFile(t, parts...), consumed)
	}
	var missing []string
	for _, f := range wantFields {
		if !consumed[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("clikit.MCPStartRequest 存在未被组合根消费的死字段（#8 M5 回归）: missing=%v want=%v", missing, wantFields)
	}
}

func collectMCPStartRequestSelectors(file *ast.File, consumed map[string]bool) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Type.Params == nil {
			continue
		}
		params := mcpStartRequestParamNames(fn.Type.Params)
		if len(params) == 0 {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if sel, okSel := n.(*ast.SelectorExpr); okSel {
				if id, okID := sel.X.(*ast.Ident); okID && params[id.Name] {
					consumed[sel.Sel.Name] = true
				}
			}
			return true
		})
	}
}

func mcpStartRequestParamNames(params *ast.FieldList) map[string]bool {
	out := make(map[string]bool)
	for _, f := range params.List {
		if !isMCPStartRequestTypeExpr(f.Type) {
			continue
		}
		for _, name := range f.Names {
			out[name.Name] = true
		}
	}
	return out
}

func isMCPStartRequestTypeExpr(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		return sel.Sel.Name == "MCPStartRequest"
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "MCPStartRequest"
}
