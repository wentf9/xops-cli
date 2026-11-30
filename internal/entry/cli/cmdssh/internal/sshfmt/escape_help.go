package sshfmt

import (
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RenderEscapeHelp 在展示边界使用本地化器预渲染交互会话 `~?` 转义帮助文本（守 core/ 零运行期 Locale 宪法）。
// 当 EscapeChar 显式禁用时返回空串。
func RenderEscapeHelp(loc *i18n.Localizer, spec option.EscapeCharSpec) string {
	if spec.IsDisabled() {
		return ""
	}
	esc := spec.String()
	if esc == "" {
		esc = "~"
	}
	return clikit.EnsureLocalizer(loc).T(i18n.KeyCLISSHEscapeHelp, i18n.BoundStr("esc", esc))
}
