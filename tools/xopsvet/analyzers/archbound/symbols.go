package archbound

import (
	"go/token"
	"go/types"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

const portsPkgPath = vetutil.ModulePrefix + "/core/ports"

func checkSymbolBoundaries(pass *analysis.Pass, pkgInfo vetutil.PkgInfo) {
	if pass.TypesInfo == nil {
		return
	}
	switch pkgInfo.Layer {
	case vetutil.LayerCoreDomain:
		checkDomainTimeSymbols(pass, "core/domain/**")
	case vetutil.LayerInternalI18n:
		checkDomainTimeSymbols(pass, "internal/i18n")
	case vetutil.LayerCoreOSFS, vetutil.LayerCoreOSFSWinPipe, vetutil.LayerCoreOSFSUnixIPC:
		checkOSFSNetSymbols(pass)
	case vetutil.LayerCoreMCPRuntime:
		checkMCPSandboxSymbols(pass)
	}
}

func checkDomainTimeSymbols(pass *analysis.Pass, layerLabel string) {
	var diags []vetutil.Diag
	for ident, obj := range pass.TypesInfo.Uses {
		if fn, isFn := obj.(*types.Func); isFn {
			if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
				continue
			}
		}
		if ident != nil && ident.Pos().IsValid() &&
			vetutil.IsPkgSymbol(obj, "time", "Now", "Since", "Until", "NewTimer", "NewTicker", "After", "Sleep", "AfterFunc", "Tick", "LoadLocation", "Local") {
			diags = append(diags, vetutil.Diag{Pos: ident.Pos(), End: ident.End(), Msg: "archbound: " + layerLabel + " 禁止使用非确定性时钟或定时符号 time." + obj.Name()})
		}
	}
	for selExpr, sel := range pass.TypesInfo.Selections {
		if selExpr != nil && sel != nil && sel.Obj() != nil && sel.Obj().Name() == "Local" &&
			vetutil.ContainsValueNamed(sel.Recv(), "time", "Time") {
			diags = append(diags, vetutil.Diag{Pos: selExpr.Sel.Pos(), End: selExpr.Sel.End(), Msg: "archbound: " + layerLabel + " 禁止使用非确定性本地时区方法 (time.Time).Local"})
		}
	}
	vetutil.ReportSortedDedup(pass, diags, false)
}

func checkMCPSandboxSymbols(pass *analysis.Pass) {
	var diags []vetutil.Diag
	for _, sym := range []string{"OperatorReadFS", "InteractionPort", "SecretPromptCapable"} {
		collectMCPSandboxSymbol(pass, sym, &diags)
	}
	vetutil.ReportSortedDedup(pass, diags, true)
}

func collectMCPSandboxSymbol(pass *analysis.Pass, sym string, diags *[]vetutil.Diag) {
	msg := "archbound: core/internal/mcpruntime 物理禁止引用 ports." + sym
	addDiag := func(pos, end token.Pos) {
		if pos.IsValid() {
			*diags = append(*diags, vetutil.Diag{Pos: pos, End: end, Msg: msg})
		}
	}
	hasSym := func(t types.Type) bool {
		return vetutil.TypeContainsLocalNamed(t, pass.Pkg, portsPkgPath, sym)
	}
	collectMCPSandboxUsesDefs(pass.TypesInfo, sym, hasSym, addDiag)
	collectMCPSandboxSelectionsTypes(pass.TypesInfo, hasSym, addDiag)
}

func collectMCPSandboxUsesDefs(info *types.Info, sym string, hasSym func(types.Type) bool, addDiag func(token.Pos, token.Pos)) {
	for ident, obj := range info.Uses {
		if ident != nil && vetutil.IsPkgSymbol(obj, portsPkgPath, sym) {
			addDiag(ident.Pos(), ident.End())
		}
	}
	for ident, obj := range info.Defs {
		if ident == nil || obj == nil {
			continue
		}
		switch obj.(type) {
		case *types.Var, *types.TypeName, *types.Func:
			if hasSym(obj.Type()) {
				addDiag(ident.Pos(), ident.End())
			}
		}
	}
}

func collectMCPSandboxSelectionsTypes(info *types.Info, hasSym func(types.Type) bool, addDiag func(token.Pos, token.Pos)) {
	for selExpr, sel := range info.Selections {
		if selExpr == nil || sel == nil {
			continue
		}
		if hasSym(sel.Recv()) || (sel.Obj() != nil && (hasSym(sel.Obj().Type()) || funcRecvHasSym(sel.Obj(), hasSym))) {
			addDiag(selExpr.Sel.Pos(), selExpr.Sel.End())
		}
	}
	for expr, tv := range info.Types {
		if expr != nil && expr.Pos().IsValid() && !tv.IsType() && hasSym(tv.Type) {
			addDiag(expr.Pos(), expr.End())
		}
	}
}

func funcRecvHasSym(obj types.Object, hasSym func(types.Type) bool) bool {
	fn, ok := obj.(*types.Func)
	if !ok || fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	return ok && sig.Recv() != nil && hasSym(sig.Recv().Type())
}
