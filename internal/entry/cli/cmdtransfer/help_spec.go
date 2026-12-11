package cmdtransfer

import (
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func SCPHelpText(loc *i18n.Localizer) string {
	return clikit.EnsureLocalizer(loc).T(i18n.KeyCLIHelpSCP)
}

func SFTPHelpText(loc *i18n.Localizer) string {
	return clikit.EnsureLocalizer(loc).T(i18n.KeyCLIHelpSFTP)
}

func SFTPSubcommandHelpText(loc *i18n.Localizer, sub string) string {
	eff := clikit.EnsureLocalizer(loc)
	switch sub {
	case "ls":
		return eff.T(i18n.KeyCLIHelpSFTPLS)
	case "stat":
		return eff.T(i18n.KeyCLIHelpSFTPStat)
	case "cat", "read":
		return eff.T(i18n.KeyCLIHelpSFTPCat)
	case "get":
		return eff.T(i18n.KeyCLIHelpSFTPGet)
	case "put":
		return eff.T(i18n.KeyCLIHelpSFTPPut)
	case "write":
		return eff.T(i18n.KeyCLIHelpSFTPWrite)
	case "patch":
		return eff.T(i18n.KeyCLIHelpSFTPPatch)
	case "mkdir":
		return eff.T(i18n.KeyCLIHelpSFTPMkdir)
	case "mv", "rename":
		return eff.T(i18n.KeyCLIHelpSFTPMV)
	case "rm":
		return eff.T(i18n.KeyCLIHelpSFTPRM)
	case "rmdir":
		return eff.T(i18n.KeyCLIHelpSFTPRmdir)
	case "chmod":
		return eff.T(i18n.KeyCLIHelpSFTPChmod)
	case "realpath":
		return eff.T(i18n.KeyCLIHelpSFTPRealpath)
	case "readlink":
		return eff.T(i18n.KeyCLIHelpSFTPReadlink)
	case "recover":
		return eff.T(i18n.KeyCLIHelpSFTPRecover)
	default:
		return eff.T(i18n.KeyCLIHelpSFTP)
	}
}
