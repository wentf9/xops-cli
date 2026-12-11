package cmdops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func UpgradeHelpText(loc *i18n.Localizer) string {
	return clikit.EnsureLocalizer(loc).T(i18n.KeyCLIHelpUpgrade)
}

func RunUpgrade(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, req, err := parseUpgradeArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Upgrade(), args), err)
	}
	rt = rt.WithCommon(common)
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, UpgradeHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(common)
	if rt.Hooks.RunUpgrade == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunUpgrade")))
	}
	res, runErr := rt.Hooks.RunUpgrade(ctx, req)
	if runErr != nil {
		return handleUpgradeError(rt, jsonOut, res, runErr)
	}
	return rt.WriteResult(jsonOut, res, func(w io.Writer) { renderUpgradeText(w, rt.Loc(), rt.StdoutStyle(false), req, res) })
}
func handleUpgradeError(rt *clikit.Runtime, jsonOut bool, res clikit.UpgradeResult, runErr error) int {
	if res.Action == "managed_externally" {
		if jsonOut {
			_ = rt.WriteResult(true, res, nil)
		} else {
			rt.WriteErr(rt.Loc().RenderError(runErr))
		}
		return clikit.ExitGeneral
	}
	if errors.Is(runErr, clikit.ErrUsage) {
		return rt.Fail(clikit.ExitUsage, jsonOut, runErr)
	}
	return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
}
func parseUpgradeArgs(args []string) (common clikit.CommonFlags, req clikit.UpgradeRequest, err error) {
	spec := clispec.Upgrade()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return common, req, err
	}
	if parsed.ShowHelp {
		common, err = clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		return common, req, err
	}
	for _, occ := range parsed.Occurrences {
		if err = applyUpgradeOccurrence(occ, &common, &req); err != nil {
			return clikit.CommonFlags{}, clikit.UpgradeRequest{}, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return clikit.CommonFlags{}, clikit.UpgradeRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return common, req, nil
}
func applyUpgradeOccurrence(occ cliflag.Occurrence, common *clikit.CommonFlags, req *clikit.UpgradeRequest) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "check":
		req.CheckOnly = occ.BoolVal
	case "force":
		req.Force = occ.BoolVal
	case "version", "repo":
		return setValidatedUpgradeFlag(occ.ID, occ.Value, req)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}
func setValidatedUpgradeFlag(kind, raw string, req *clikit.UpgradeRequest) error {
	v := strings.TrimSpace(raw)
	if v == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--"+kind), i18n.BoundStr("value", raw))
	}
	if kind == "version" {
		semverPat := `^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
			`(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?` +
			`(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`
		if !regexp.MustCompile(semverPat).MatchString(v) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyHostUpdaterInvalidVersion, i18n.BoundStr("version", v))
		}
		req.Version = v
	} else if owner, name, ok := strings.Cut(v, "/"); !ok ||
		!regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$`).MatchString(v) ||
		owner == "." || owner == ".." || name == "." || name == ".." {
		return i18n.EF(clikit.ErrUsage, i18n.KeyHostUpdaterInvalidRepo, i18n.BoundStr("repo", v))
	} else {
		req.Repo = v
	}
	return nil
}
func renderUpgradeText(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, req clikit.UpgradeRequest, res clikit.UpgradeResult) {
	switch eff := clikit.EnsureLocalizer(loc); res.Action {
	case "check":
		renderUpgradeCheckText(w, eff, st, req, res)
	case "up_to_date":
		line := eff.T(i18n.KeyCLIUpgradeUpToDate,
			i18n.BoundStr("current", termkit.SanitizeDisplay(res.CurrentVersion)),
			i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)),
		)
		_, _ = fmt.Fprintln(w, st.Muted(line))
	case "upgraded":
		line := eff.T(i18n.KeyCLIUpgradeDone,
			i18n.BoundStr("current", opsfmt.PaintParam(st, termstyle.RoleMuted, res.CurrentVersion)),
			i18n.BoundStr("target", opsfmt.PaintParam(st, termstyle.RoleAccent, res.TargetVersion)),
			i18n.BoundStr("path", termkit.SanitizeDisplay(res.BinaryPath)),
		)
		_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleSuccess))
		writeUpgradeMetaLines(w, eff, st, res)
	}
}
func renderUpgradeCheckText(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, req clikit.UpgradeRequest, res clikit.UpgradeResult) {
	if !res.UpdateAvailable {
		line := loc.T(i18n.KeyCLIUpgradeUpToDate,
			i18n.BoundStr("current", termkit.SanitizeDisplay(res.CurrentVersion)),
			i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)),
		)
		_, _ = fmt.Fprintln(w, st.Muted(line))
		if res.PackageManagerCommand != "" {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIUpgradeManagedNotice,
				i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)),
				i18n.BoundStr("command", opsfmt.PaintParam(st, termstyle.RoleAccent, res.PackageManagerCommand)),
			))
		}
		return
	}
	avail := loc.T(i18n.KeyCLIUpgradeCheckAvailable,
		i18n.BoundStr("current", opsfmt.PaintParam(st, termstyle.RoleMuted, res.CurrentVersion)),
		i18n.BoundStr("target", opsfmt.PaintParam(st, termstyle.RoleAccent, res.TargetVersion)),
		i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)),
		i18n.BoundStr("repo", termkit.SanitizeDisplay(res.Repo)),
	)
	_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(avail, st, termstyle.RoleSuccess))
	writeUpgradeMetaLines(w, loc, st, res)
	switch cmd := formatUpgradeHintCmd(req, res); {
	case res.PackageManagerCommand != "":
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIUpgradeManagedNotice,
			i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)),
			i18n.BoundStr("command", opsfmt.PaintParam(st, termstyle.RoleAccent, res.PackageManagerCommand)),
		))
	case res.Channel == "nix":
		_, _ = fmt.Fprintln(w, st.Hint(loc.T(i18n.KeyCLIUpgradeManagedNoCmd, i18n.BoundStr("channel", termkit.SanitizeDisplay(res.Channel)))))
	case res.Channel != "script":
		_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLIUpgradeCheckUnknownHint)))
	case cmd != "xops upgrade":
		_, _ = fmt.Fprintln(w, st.Hint(loc.T(i18n.KeyCLIUpgradeCheckHintCmd,
			i18n.BoundStr("command", termkit.SanitizeDisplay(cmd)),
			i18n.BoundStr("target", termkit.SanitizeDisplay(res.TargetVersion)),
		)))
	default:
		_, _ = fmt.Fprintln(w, st.Hint(loc.T(i18n.KeyCLIUpgradeCheckHint, i18n.BoundStr("target", termkit.SanitizeDisplay(res.TargetVersion)))))
	}
}
func formatUpgradeHintCmd(req clikit.UpgradeRequest, res clikit.UpgradeResult) string {
	cmd := "xops upgrade"
	if req.Version != "" {
		cmd += " --version " + cmp.Or(res.TargetVersion, req.Version)
	} else if cur := strings.ToLower(strings.TrimSpace(res.CurrentVersion)); cur == "dev" || cur == "(devel)" || cur == "unknown" || strings.Contains(cur, "-dirty") {
		cmd += " --force"
	}
	if req.Repo != "" {
		cmd += " --repo " + req.Repo
	}
	return cmd
}
func writeUpgradeMetaLines(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, res clikit.UpgradeResult) {
	if res.SHA256 != "" && res.AssetName != "" {
		line := loc.T(i18n.KeyCLIUpgradeSHA256,
			i18n.BoundStr("asset", termkit.SanitizeDisplay(res.AssetName)),
			i18n.BoundStr("sha256", opsfmt.PaintParam(st, termstyle.RoleMuted, res.SHA256)),
		)
		_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleLabel))
	}
	if res.ReleaseURL != "" {
		line := loc.T(i18n.KeyCLIUpgradeReleaseURL,
			i18n.BoundStr("url", opsfmt.PaintParam(st, termstyle.RoleAccent, res.ReleaseURL)),
		)
		_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleLabel))
	}
}
