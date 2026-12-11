// 命令 xopsvet 汇总 12 个正交静态分析器，通过 go vet -vettool 执行全仓检查。
package main

import (
	"golang.org/x/tools/go/analysis/multichecker"

	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/archbound"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/codebudget"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/digestcover"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/failclosed"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/i18nguard"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/linearlease"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/noimplicit"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/osboundary"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/seamguard"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/secretbox"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/secrettaint"
	"github.com/wentf9/xops-cli/tools/xopsvet/analyzers/sumexhaust"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/secretfact"
)

func main() {
	sf := secretfact.NewAnalyzer()
	multichecker.Main(
		archbound.NewAnalyzer(),
		codebudget.NewAnalyzer(),
		noimplicit.NewAnalyzer(),
		osboundary.NewAnalyzer(),
		sumexhaust.NewAnalyzer(),
		failclosed.NewAnalyzer(),
		digestcover.NewAnalyzer(),
		secretbox.NewAnalyzer(sf),
		secrettaint.NewAnalyzer(sf),
		linearlease.NewAnalyzer(sf),
		i18nguard.NewAnalyzer(),
		seamguard.NewAnalyzer(),
	)
}
