// Package osboundary 实现裸 OS/exec/env 边界与 RemotePath 禁 filepath SSA 静态分析器。
package osboundary

import (
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetssa"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

func NewAnalyzer() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "osboundary",
		Doc:  "检查并禁止白名单外裸 OS 文件/锁/ACL/os.Root、env/exec 调用及对 RemotePath 使用 path/filepath",
		Requires: []*analysis.Analyzer{
			inspect.Analyzer,
			buildssa.Analyzer,
		},
		Run: run,
	}
}

func run(pass *analysis.Pass) (any, error) {
	if vetutil.IsSyntheticTestMain(pass) || pass.TypesInfo == nil {
		return nil, nil
	}
	pkgInfo := vetutil.ClassifyPass(pass)
	s := vetssa.PackageSSA(pass)
	checkOSSymbols(pass, s, pkgInfo)
	checkRemotePathFilepath(pass, s)
	return nil, nil
}
