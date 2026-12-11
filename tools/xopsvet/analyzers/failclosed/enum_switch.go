package failclosed

import (
	"cmp"
	"go/ast"
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const maxClosedEnumValues = 64

type failClosedEnumValue struct {
	Key  string
	Name string
}

type failClosedEnumFact struct {
	Values []failClosedEnumValue
}

func (*failClosedEnumFact) AFact() {}

func (*failClosedEnumFact) String() string { return "failclosedenum" }

func exportFailClosedEnumFact(
	pass *analysis.Pass,
	ts *ast.TypeSpec,
	tn *types.TypeName,
	basic *types.Basic,
	consts []constDef,
	localEnums map[types.Object]*failClosedEnumFact,
) {
	if basic.Info()&types.IsInteger == 0 && basic.Kind() != types.String {
		return
	}
	values := collectNonZeroEnumValues(vetutil.IsPosInTestFile(pass, ts.Pos()), basic, consts)
	if len(values) == 0 || len(values) > maxClosedEnumValues {
		return
	}
	fact := &failClosedEnumFact{Values: values}
	localEnums[tn] = fact
	pass.ExportObjectFact(tn, fact)
}

func collectNonZeroEnumValues(tsInTest bool, basic *types.Basic, consts []constDef) []failClosedEnumValue {
	byKey := make(map[string]failClosedEnumValue)
	for _, cd := range consts {
		if (!tsInTest && cd.inTest) || isZeroConstVal(cd.obj.Val(), basic) {
			continue
		}
		key, ok := enumConstKey(cd.obj.Val(), basic)
		if !ok {
			continue
		}
		prev, exists := byKey[key]
		if !exists || preferEnumConstName(prev.Name, cd.obj.Name()) {
			byKey[key] = failClosedEnumValue{Key: key, Name: cd.obj.Name()}
		}
	}
	out := make([]failClosedEnumValue, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b failClosedEnumValue) int {
		if c := cmp.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func preferEnumConstName(prev, next string) bool {
	prevExp, nextExp := isExportedName(prev), isExportedName(next)
	if prevExp != nextExp {
		return nextExp
	}
	return next < prev
}

func isExportedName(name string) bool {
	return len(name) > 0 && name[0] >= 'A' && name[0] <= 'Z'
}

func enumConstKey(val constant.Value, basic *types.Basic) (string, bool) {
	if val == nil || basic == nil {
		return "", false
	}
	if basic.Info()&types.IsInteger != 0 {
		iv := constant.ToInt(val)
		if iv.Kind() != constant.Int {
			return "", false
		}
		return "i:" + iv.ExactString(), true
	}
	if basic.Kind() == types.String && val.Kind() == constant.String {
		return "s:" + constant.StringVal(val), true
	}
	return "", false
}

func checkFailClosedEnumSwitches(pass *analysis.Pass, localEnums map[types.Object]*failClosedEnumFact) {
	vetutil.InspectorOf(pass).Preorder([]ast.Node{(*ast.SwitchStmt)(nil)}, func(n ast.Node) {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil || sw.Body == nil {
			return
		}
		checkSingleEnumSwitch(pass, sw, localEnums)
	})
}

type enumSwitchScan struct {
	covered        map[string]bool
	defaultClause  *ast.CaseClause
	hasDynamicCase bool
	caseCount      int
	returningCases int
}

func scanEnumSwitchBody(info *types.Info, body *ast.BlockStmt, basic *types.Basic, capHint int) enumSwitchScan {
	res := enumSwitchScan{covered: make(map[string]bool, capHint)}
	for _, stmt := range body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		if cc.List == nil {
			res.defaultClause = cc
			continue
		}
		res.caseCount++
		if caseEndsWithReturn(cc.Body) {
			res.returningCases++
		}
		if collectEnumCaseKeys(info, cc.List, basic, res.covered) {
			res.hasDynamicCase = true
		}
	}
	return res
}

func checkSingleEnumSwitch(pass *analysis.Pass, sw *ast.SwitchStmt, localEnums map[types.Object]*failClosedEnumFact) {
	named, basic, fact := resolveFailClosedEnum(pass, pass.TypesInfo.TypeOf(sw.Tag), localEnums)
	if fact == nil || len(fact.Values) == 0 {
		return
	}
	scan := scanEnumSwitchBody(pass.TypesInfo, sw.Body, basic, len(fact.Values))
	typeName := formatEnumTypeName(pass.Pkg, named)
	baseTypeName := named.Origin().Obj().Name()
	if scan.defaultClause != nil {
		checkEnumDefaultPolarity(pass, sw, scan.defaultClause, typeName, baseTypeName)
		return
	}
	if scan.hasDynamicCase || scan.caseCount == 0 || scan.returningCases != scan.caseCount {
		return
	}
	missing := findMissingEnumValues(fact.Values, scan.covered)
	checkNoDefaultEnumSwitch(pass, sw, typeName, baseTypeName, missing)
}

func checkNoDefaultEnumSwitch(
	pass *analysis.Pass,
	sw *ast.SwitchStmt,
	typeName string,
	baseTypeName string,
	missing []string,
) {
	enclosing, funcName, sig := enclosingFuncMeta(pass, sw)
	nextRet := findImmediateNextReturn(enclosing, sw)
	if nextRet == nil {
		return
	}
	state := newEnumDefaultState(pass, enclosing, sw, funcName, typeName, baseTypeName, sig)
	if state.tagPreValidated && len(missing) == 0 {
		return
	}
	if checkEnumFallthroughReturn(nextRet, state) {
		return
	}
	if len(missing) == 0 || vetutil.IsPosInTestFile(pass, sw.Pos()) {
		return
	}
	if isFailClosedFallthroughReturn(nextRet, state) {
		return
	}
	pass.ReportRangef(sw, "failclosed: //xops:failclosed 枚举 %s 的返回型 switch 缺少分支 %s 且无 fail-closed default 分支", typeName, strings.Join(missing, ", "))
}

func findImmediateNextReturn(enclosing ast.Node, sw *ast.SwitchStmt) *ast.ReturnStmt {
	if enclosing == nil || sw == nil {
		return nil
	}
	var found *ast.ReturnStmt
	done := false
	ast.Inspect(enclosing, func(n ast.Node) bool {
		if done || n == nil {
			return false
		}
		blk, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		if ret, matched := nextReturnInBlock(blk, sw); matched {
			found, done = ret, true
			return false
		}
		return true
	})
	return found
}

func nextReturnInBlock(blk *ast.BlockStmt, sw *ast.SwitchStmt) (*ast.ReturnStmt, bool) {
	for i, stmt := range blk.List {
		if stmt != sw {
			continue
		}
		if i+1 < len(blk.List) {
			ret, _ := blk.List[i+1].(*ast.ReturnStmt)
			return ret, true
		}
		return nil, true
	}
	return nil, false
}

func caseEndsWithReturn(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	_, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	return ok
}

func resolveFailClosedEnum(
	pass *analysis.Pass,
	t types.Type,
	localEnums map[types.Object]*failClosedEnumFact,
) (*types.Named, *types.Basic, *failClosedEnumFact) {
	if t == nil {
		return nil, nil, nil
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named == nil || named.Origin() == nil || named.Origin().Obj() == nil {
		return nil, nil, nil
	}
	basic, ok := named.Underlying().(*types.Basic)
	if !ok || (basic.Info()&types.IsInteger == 0 && basic.Kind() != types.String) {
		return nil, nil, nil
	}
	origObj := named.Origin().Obj()
	if fact := localEnums[origObj]; fact != nil {
		return named, basic, fact
	}
	var imported failClosedEnumFact
	if pass.ImportObjectFact(origObj, &imported) && len(imported.Values) > 0 {
		return named, basic, &imported
	}
	return nil, nil, nil
}

func collectEnumCaseKeys(info *types.Info, exprs []ast.Expr, basic *types.Basic, covered map[string]bool) bool {
	hasDynamic := false
	for _, expr := range exprs {
		tv, ok := info.Types[expr]
		if !ok || tv.Value == nil {
			hasDynamic = true
			continue
		}
		if key, valid := enumConstKey(tv.Value, basic); valid {
			covered[key] = true
		}
	}
	return hasDynamic
}

func findMissingEnumValues(values []failClosedEnumValue, covered map[string]bool) []string {
	var missing []string
	for _, v := range values {
		if !covered[v.Key] {
			missing = append(missing, v.Name)
		}
	}
	return missing
}

func formatEnumTypeName(passPkg *types.Package, named *types.Named) string {
	return types.TypeString(named, func(p *types.Package) string {
		if p == nil || p == passPkg {
			return ""
		}
		return p.Name()
	})
}
