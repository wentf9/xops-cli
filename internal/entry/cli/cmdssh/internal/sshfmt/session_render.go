package sshfmt

import (
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type activeTunnelSummary struct {
	OK         bool                `json:"ok"`
	Target     string              `json:"target"`
	MasterSock string              `json:"master_socket,omitzero"`
	Forwards   []forwardRecordView `json:"forwards,omitzero"`
}

type forwardRecordView struct {
	Direction  engine.ForwardDirection `json:"direction"`
	BindAddr   string                  `json:"bind_addr"`
	TargetAddr string                  `json:"target_addr,omitzero"`
}

type muxResponseView struct {
	OK        bool   `json:"ok"`
	Action    string `json:"action"`
	Alive     bool   `json:"alive"`
	MasterPID uint32 `json:"master_pid,omitzero"`
	Detail    string `json:"detail,omitzero"`
}

// AnnounceActiveSession 输出当前已激活的 ControlMaster 与端口/TUN 转发监听摘要（支持 JSON 与本地化文本）。
func AnnounceActiveSession(rt *clikit.Runtime, jsonOut bool, target string, infos []engine.ForwardInfo, master *engine.ControlMasterInfo) {
	summary := activeTunnelSummary{OK: true, Target: target}
	if master != nil && master.IsValid() {
		summary.MasterSock = master.SocketPath().String()
	}
	for _, info := range infos {
		if !info.IsValid() {
			continue
		}
		summary.Forwards = append(summary.Forwards, forwardRecordView{
			Direction:  info.Spec().Direction(),
			BindAddr:   info.BoundAddr(),
			TargetAddr: info.Spec().TargetAddr(),
		})
	}
	loc := rt.Loc()
	_ = rt.WriteResult(jsonOut, summary, func(w io.Writer) {
		if summary.MasterSock != "" {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHMasterActive, i18n.BoundStr("socket", summary.MasterSock)))
		}
		for _, f := range summary.Forwards {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHForwardListening, i18n.Str("direction", f.Direction.String()), i18n.BoundStr("bind", f.BindAddr), i18n.BoundStr("target", f.TargetAddr)))
		}
	})
}

// ReportPolicyForwardFailures 将配置级转发激活失败明细逐条写入 stderr。
func ReportPolicyForwardFailures(rt *clikit.Runtime, failures []engine.ForwardActivationFailure) {
	if len(failures) == 0 {
		return
	}
	loc := rt.Loc()
	for _, f := range failures {
		if !f.IsValid() {
			continue
		}
		rt.WriteErr(loc.T(
			i18n.KeyCLISSHForwardFailed,
			i18n.Str("direction", f.Spec().Direction().String()),
			i18n.BoundStr("bind", f.Spec().BindAddr()),
			i18n.BoundStr("err", loc.RenderError(f.Err())),
		))
	}
}

// RenderMuxResponse 渲染 ControlMaster 控制回执；文本模式保留 OpenSSH `-O` 兼容英文机器输出契约。
func RenderMuxResponse(rt *clikit.Runtime, jsonOut bool, action engine.MuxControlAction, resp engine.MuxControlResponse) int {
	ok := action != engine.MuxActionCheck || resp.Alive()
	code := clikit.ExitOK
	if !ok {
		code = clikit.ExitSSHError
	}
	view := muxResponseView{
		OK:        ok,
		Action:    action.String(),
		Alive:     resp.Alive(),
		MasterPID: resp.MasterPID(),
		Detail:    resp.Detail(),
	}
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		if resp.Alive() {
			_, _ = fmt.Fprintf(w, "mux %s: master running (pid=%d) %s\n", action, resp.MasterPID(), strings.TrimSpace(resp.Detail()))
			return
		}
		if action == engine.MuxActionCheck {
			_, _ = fmt.Fprintf(w, "mux %s: master not running %s\n", action, strings.TrimSpace(resp.Detail()))
			return
		}
		_, _ = fmt.Fprintf(w, "mux %s: ok %s\n", action, strings.TrimSpace(resp.Detail()))
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

// FinishExecOutcome 按 JSON 或本地化文本模式渲染单机 SSH/Exec 执行结果并返回规范退出码。
func FinishExecOutcome(rt *clikit.Runtime, outcome execution.ExecutionOutcome, runErr error, stdoutText, stderrText string, jsonOut bool) int {
	loc := rt.Loc()
	if jsonOut {
		view, code, _ := clikit.BuildExecOutcomeViewLocalized(loc, outcome, runErr, stdoutText, stderrText)
		if mErr := clikit.WriteJSON(rt.Stdout, view); mErr != nil {
			rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(mErr))))
			return clikit.ExitGeneral
		}
		return code
	}
	code, diag, _ := clikit.MapOutcomeToExitLocalized(loc, outcome, runErr)
	if diag != "" {
		rt.WriteErr(diag)
	}
	return code
}

// ReportCleanupError 将隧道/主控清理故障输出至 stderr，并在业务原退出码为 0 时失败关闭提升为 ExitGeneral。
func ReportCleanupError(rt *clikit.Runtime, err error, exitCode *int) {
	if err == nil {
		return
	}
	loc := rt.Loc()
	rt.WriteErr(loc.T(i18n.KeyCLICleanupFailed, i18n.BoundStr("err", loc.RenderError(err))))
	if *exitCode == clikit.ExitOK {
		*exitCode = clikit.ExitGeneral
	}
}

// FailAfterAnnounce 在 AnnounceActiveSession 已输出启动信息后处理等待期故障：
// JSON 模式下绝不向 stdout 追加第二个 JSON 文档，仅将错误写入 stderr 并返回 ExitSSHError。
func FailAfterAnnounce(rt *clikit.Runtime, jsonOut bool, err error) int {
	if jsonOut {
		rt.WriteErr(rt.Loc().RenderError(err))
		return clikit.ExitSSHError
	}
	return rt.Fail(clikit.ExitSSHError, false, err)
}
