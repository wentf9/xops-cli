package sshfmt

import (
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
