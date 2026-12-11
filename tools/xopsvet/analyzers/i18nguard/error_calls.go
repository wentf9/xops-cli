package i18nguard

import (
	"go/ast"
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const migrateWizardPkgPrefix = vetutil.ModulePrefix + "/internal/migrate/wizard"

func checkRawErrorConstructions(pass *analysis.Pass, pkgInfo vetutil.PkgInfo) {
	if !isRule2EnforcedPkg(pkgInfo) {
		return
	}
	checkBannedErrorUses(pass)
	checkCustomErrorTypes(pass)
}

func isRule2EnforcedPkg(pkgInfo vetutil.PkgInfo) bool {
	if pkgInfo.IsExternalTest {
		return false
	}
	switch pkgInfo.Layer {
	case vetutil.LayerEntry, vetutil.LayerCmdXops, vetutil.LayerCmdMigrate, vetutil.LayerCoreEngine:
		return true
	case vetutil.LayerMigrate:
		return matchPkgPrefix(pkgInfo.BasePath, migrateWizardPkgPrefix)
	default:
		return false
	}
}

func checkBannedErrorUses(pass *analysis.Pass) {
	vetutil.InspectorOf(pass).Preorder([]ast.Node{(*ast.Ident)(nil)}, func(n ast.Node) {
		id, ok := n.(*ast.Ident)
		if !ok || vetutil.IsPosInTestFile(pass, id.Pos()) {
			return
		}
		obj := pass.TypesInfo.Uses[id]
		if vetutil.IsPkgSymbol(obj, "errors", "New") {
			pass.ReportRangef(id, "i18nguard: 禁止引用 errors.New，请使用 i18n 结构化错误构造器（Sentinel/E/EF/Wrap/WrapS）")
		} else if vetutil.IsPkgSymbol(obj, "fmt", "Errorf") {
			pass.ReportRangef(id, "i18nguard: 禁止引用 fmt.Errorf，请使用 i18n 结构化错误构造器（E/EF/Wrap/WrapS）")
		}
	})
}

func checkCustomErrorTypes(pass *analysis.Pass) {
	vetutil.ForEachTypeSpec(pass, func(file *ast.File, _ *ast.GenDecl, ts *ast.TypeSpec) {
		if vetutil.IsTestFile(pass, file) || ts.Assign.IsValid() {
			return
		}
		obj, ok := pass.TypesInfo.Defs[ts.Name].(*types.TypeName)
		if !ok || obj == nil || obj.Type() == nil {
			return
		}
		t := types.Unalias(obj.Type())
		if _, isIface := t.Underlying().(*types.Interface); isIface {
			return
		}
		ms := prodErrorMethodSet(pass, t)
		if ms == nil {
			return
		}
		if isStringUnderlying(t) {
			pass.ReportRangef(ts.Name, "i18nguard: 禁止声明基于 string 的自定义错误类型 %s，请使用 i18n 结构化错误体系", ts.Name.Name)
			return
		}
		if !hasProdLocalizableView(pass, ms) {
			pass.ReportRangef(ts.Name, "i18nguard: 自定义错误类型 %s 必须在匹配的接收者方法集上实现 LocalizableView() core/domain/i18n.ErrorNode", ts.Name.Name)
		}
	})
}

func isStringUnderlying(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

func prodErrorMethodSet(pass *analysis.Pass, t types.Type) *types.MethodSet {
	errIface := builtinErrorInterface()
	if errIface == nil {
		return nil
	}
	if types.Implements(t, errIface) {
		if ms := types.NewMethodSet(t); isProdMethod(pass, ms.Lookup(pass.Pkg, "Error")) {
			return ms
		}
		return nil
	}
	ptr := types.NewPointer(t)
	if !types.Implements(ptr, errIface) {
		return nil
	}
	if ms := types.NewMethodSet(ptr); isProdMethod(pass, ms.Lookup(pass.Pkg, "Error")) {
		return ms
	}
	return nil
}

func builtinErrorInterface() *types.Interface {
	errObj := types.Universe.Lookup("error")
	if errObj == nil {
		return nil
	}
	iface, _ := errObj.Type().Underlying().(*types.Interface)
	return iface
}

func isProdMethod(pass *analysis.Pass, sel *types.Selection) bool {
	return sel != nil && sel.Obj() != nil && !vetutil.IsPosInTestFile(pass, sel.Obj().Pos())
}

func hasProdLocalizableView(pass *analysis.Pass, ms *types.MethodSet) bool {
	sel := ms.Lookup(pass.Pkg, "LocalizableView")
	if !isProdMethod(pass, sel) {
		return false
	}
	fn, ok := sel.Obj().(*types.Func)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Variadic() || sig.Params().Len() != 0 || sig.Results().Len() != 1 {
		return false
	}
	named, ok := types.Unalias(sig.Results().At(0).Type()).(*types.Named)
	return ok && named != nil && vetutil.IsPkgSymbol(named.Obj(), coreDomainI18nPkgPath, "ErrorNode")
}
