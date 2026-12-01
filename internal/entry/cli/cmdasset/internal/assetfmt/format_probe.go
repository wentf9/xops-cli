package assetfmt

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// HostProbeItemView 描述 `hosts probe` 单个目标的 Shell/提权探测与可选 CAS 保存结果（规范 JSON 视图）。
type HostProbeItemView struct {
	Target          string                            `json:"target"`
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
	causeErr        error
}

// SetCause 记录用于本地化文本渲染的底层错误与脱敏规范英文错误摘要。
func (v *HostProbeItemView) SetCause(err error) {
	if err == nil {
		return
	}
	v.causeErr = err
	v.Error = security.SanitizePromptText(err.Error())
	v.ErrorCode = clikit.ClassifyErrorCode(err)
}

// HostProbeReportView 描述 `hosts probe` 批量或单机探测汇总视图。
type HostProbeReportView struct {
	OK        bool                `json:"ok"`
	Total     int                 `json:"total"`
	Succeeded int                 `json:"succeeded"`
	Failed    int                 `json:"failed"`
	Saved     int                 `json:"saved"`
	Results   []HostProbeItemView `json:"results"`
}

// RenderHostProbeReport 输出 `hosts probe` 的确定性 JSON 或双语文本结果，并在存在失败目标时返回 ExitGeneral。
func RenderHostProbeReport(rt *clikit.Runtime, view HostProbeReportView, jsonOut bool) int {
	loc := rt.Loc()
	code := clikit.ExitOK
	if view.Failed > 0 {
		code = clikit.ExitGeneral
	}
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsProbeSummary,
			i18n.Int("total", view.Total),
			i18n.Int("succeeded", view.Succeeded),
			i18n.Int("failed", view.Failed),
			i18n.Int("saved", view.Saved),
		))
		for _, item := range view.Results {
			writeHostProbeLine(loc, w, item)
		}
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func writeHostProbeLine(loc *i18n.Localizer, w io.Writer, item HostProbeItemView) {
	if !item.OK {
		errText := item.Error
		if item.causeErr != nil {
			errText = loc.RenderError(item.causeErr)
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsProbeFail,
			i18n.BoundStr("target", item.Target),
			i18n.BoundStr("err", security.SanitizePromptText(errText)),
		))
		return
	}
	osFam := item.OSFamily
	if osFam == "" {
		osFam = "-"
	}
	if item.PrivilegeMethod != "" {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsProbeOKPriv,
			i18n.BoundStr("target", item.Target),
			i18n.Str("dialect", item.Dialect),
			i18n.Str("interpreter", item.Interpreter),
			i18n.BoundStr("os", osFam),
			i18n.Str("privilege", item.PrivilegeMethod),
			i18n.Bool("saved", item.Saved),
		))
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIHostsProbeOK,
		i18n.BoundStr("target", item.Target),
		i18n.Str("dialect", item.Dialect),
		i18n.Str("interpreter", item.Interpreter),
		i18n.BoundStr("os", osFam),
		i18n.Bool("saved", item.Saved),
	))
}

// VerifyEnrollView 描述 `hosts add-node --verify` 完成首连密钥验证并 CAS 入库后的规范 JSON 输出视图。
type VerifyEnrollView struct {
	OK                 bool                              `json:"ok"`
	Action             string                            `json:"action"`
	NodeID             string                            `json:"node_id"`
	Verified           bool                              `json:"verified"`
	HostKeyFingerprint string                            `json:"host_key_fingerprint,omitzero"`
	NewRevision        algebraic.Option[engine.Revision] `json:"new_revision,omitzero"`
}

// RenderVerifyEnrollResult 输出 `hosts add-node --verify` 结果。
func RenderVerifyEnrollResult(rt *clikit.Runtime, res engine.PendingEnrollmentResult, jsonOut bool) int {
	fpStr := ""
	if fp, ok := res.HostKeyFingerprint().Get(); ok && fp.IsValid() {
		fpStr = fp.String()
	}
	revStr := ""
	if rev, ok := res.Revision().Get(); ok && rev.IsValid() {
		revStr = rev.String()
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
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsVerifyEnrolled,
			i18n.BoundStr("node", view.NodeID),
			i18n.BoundStr("fingerprint", fpStr),
			i18n.BoundStr("rev", revStr),
		))
	})
}
