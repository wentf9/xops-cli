package noimplicit

import (
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

func checkNolintComments(pass *analysis.Pass, pkgInfo vetutil.PkgInfo) {
	for _, file := range pass.Files {
		if vetutil.AllowNolintInFile(pass, file, pkgInfo) {
			continue
		}
		msg := "noimplicit: 白名单包外禁止使用行内 //nolint 注解"
		if vetutil.AllowNolint(pkgInfo) {
			msg = "noimplicit: 测试文件（含特权包白盒 *_test.go）禁止使用行内 //nolint 注解"
		}
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if vetutil.HasNolintComment(c) {
					pass.ReportRangef(c, "%s", msg)
				}
			}
		}
	}
}
