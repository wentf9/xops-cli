package assetconfig

import (
	"io"
	"strings"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func RunSchema(rt *clikit.Runtime, args []string, helpFn func(*i18n.Localizer) string) int {
	spec := assetfmt.ConfigLeafSpec("schema")
	var (
		common clikit.CommonFlags
		format string
	)
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		if occ.ID == "format" {
			format = strings.ToLower(strings.TrimSpace(occ.Value))
		}
		return nil
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if format == "" {
		format = "csv"
	}
	loc := rt.Loc()
	switch format {
	case "csv":
		return rt.WriteResult(jsonOut, ConfigCSVSchemaDescriptor(), func(w io.Writer) {
			_, _ = io.WriteString(w, strings.TrimRight(loc.T(i18n.KeyCLIConfigSchemaCSVText), "\n")+"\n")
		})
	case "xlsx":
		return rt.WriteResult(jsonOut, ConfigXLSXSchemaDescriptor(), func(w io.Writer) {
			_, _ = io.WriteString(w, strings.TrimRight(loc.T(i18n.KeyCLIConfigSchemaXLSXText), "\n")+"\n")
		})
	case "openssh":
		return rt.WriteResult(jsonOut, ConfigOpenSSHSchemaDescriptor(), func(w io.Writer) {
			_, _ = io.WriteString(w, strings.TrimRight(loc.T(i18n.KeyCLIConfigSchemaOpenSSHText), "\n")+"\n")
		})
	default:
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--format"), i18n.Str("allowed", "csv|xlsx|openssh"), i18n.BoundStr("value", format)))
	}
}
