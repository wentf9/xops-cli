package assetfmt

import (
	"fmt"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type HostProbeItemView struct {
	Target          string                            `json:"target"`
	DisplayTarget   string                            `json:"display_target,omitzero"`
	OK              bool                              `json:"ok"`
	Dialect         string                            `json:"dialect,omitzero"`
	Interpreter     string                            `json:"interpreter,omitzero"`
	OSFamily        string                            `json:"os_family,omitzero"`
	ProbeStage      uint8                             `json:"probe_stage,omitzero"`
	PrivilegeMethod string                            `json:"privilege_method,omitzero"`
	Saved           bool                              `json:"saved,omitzero"`
	NewRevision     algebraic.Option[engine.Revision] `json:"new_revision,omitzero"`
	Error           string                            `json:"error,omitzero"`
	ErrorCode       string                            `json:"error_code,omitzero"`
	Duration        time.Duration                     `json:"-"`
	causeErr        error
}

func (v *HostProbeItemView) SetCause(err error) {
	if err == nil {
		return
	}
	v.causeErr = err
	v.Error = security.SanitizePromptText(err.Error())
	v.ErrorCode = clikit.ClassifyErrorCode(err)
}

type HostProbeReportView struct {
	OK            bool                `json:"ok"`
	Total         int                 `json:"total"`
	Succeeded     int                 `json:"succeeded"`
	Failed        int                 `json:"failed"`
	Saved         int                 `json:"saved"`
	Results       []HostProbeItemView `json:"results"`
	TotalDuration time.Duration       `json:"-"`
	ShowPrivilege bool                `json:"-"`
	ShowSaved     bool                `json:"-"`
}

func RenderHostProbeReport(rt *clikit.Runtime, view HostProbeReportView, jsonOut bool) int {
	code := clikit.ExitOK
	if view.Failed > 0 {
		code = clikit.ExitGeneral
	}
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		rows := make([]assetview.ProbeItemRow, len(view.Results))
		for i, item := range view.Results {
			rows[i] = assetview.ProbeItemRow{
				Target:          item.Target,
				DisplayTarget:   item.DisplayTarget,
				OK:              item.OK,
				Dialect:         item.Dialect,
				Interpreter:     item.Interpreter,
				OSFamily:        item.OSFamily,
				PrivilegeMethod: item.PrivilegeMethod,
				Saved:           item.Saved,
				Duration:        item.Duration,
				ErrorText:       item.Error,
				CauseErr:        item.causeErr,
			}
		}
		assetview.RenderProbeHuman(
			rt, w, rows, view.Succeeded, view.Failed, view.Saved,
			view.TotalDuration, view.ShowPrivilege, view.ShowSaved || view.Saved > 0,
		)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

type VerifyEnrollView struct {
	OK                 bool                              `json:"ok"`
	Action             string                            `json:"action"`
	NodeID             string                            `json:"node_id"`
	Verified           bool                              `json:"verified"`
	HostKeyFingerprint string                            `json:"host_key_fingerprint,omitzero"`
	NewRevision        algebraic.Option[engine.Revision] `json:"new_revision,omitzero"`
}

func RenderVerifyEnrollResult(rt *clikit.Runtime, res engine.PendingEnrollmentResult, jsonOut bool) int {
	fpStr := ""
	if fp, ok := res.HostKeyFingerprint().Get(); ok && fp.IsValid() {
		fpStr = fp.String()
	}
	revStr := ""
	if rev, ok := res.Revision().Get(); ok && rev.IsValid() {
		revStr = termkit.ShortRevision(rev.String())
	}
	view := VerifyEnrollView{
		OK:                 true,
		Action:             "verify_enroll_node",
		NodeID:             res.TargetNode().String(),
		Verified:           true,
		HostKeyFingerprint: fpStr,
		NewRevision:        res.Revision(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIHostsVerifyEnrolled,
			i18n.BoundStr("node", view.NodeID),
			i18n.BoundStr("fingerprint", fpStr),
			i18n.BoundStr("rev", revStr),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}
