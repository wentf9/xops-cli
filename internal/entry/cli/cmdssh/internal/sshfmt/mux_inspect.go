package sshfmt

import (
	"fmt"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type muxConnInfoView struct {
	OK               bool                                 `json:"ok"`
	MasterPID        uint32                               `json:"master_pid"`
	Endpoint         string                               `json:"endpoint"`
	User             string                               `json:"user,omitzero"`
	HopCount         uint32                               `json:"hop_count"`
	HopDigest        string                               `json:"hop_digest"`
	Uptime           algebraic.Duration                   `json:"uptime"`
	Idle             algebraic.Duration                   `json:"idle"`
	Persist          string                               `json:"persist"`
	PersistRemaining algebraic.Option[algebraic.Duration] `json:"persist_remaining,omitzero"`
}

type muxForwardSnapshotView struct {
	Direction      string `json:"direction"`
	BindKind       string `json:"bind_kind,omitzero"`
	BindAddr       string `json:"bind_addr"`
	TargetKind     string `json:"target_kind,omitzero"`
	TargetAddr     string `json:"target_addr,omitzero"`
	BoundAddr      string `json:"bound_addr"`
	ActiveConns    uint32 `json:"active_conns"`
	ReverseDynamic bool   `json:"reverse_dynamic,omitzero"`
}

type muxChannelsView struct {
	OK                 bool                     `json:"ok"`
	ActiveSessions     uint32                   `json:"active_sessions"`
	ActiveForwardConns uint64                   `json:"active_forward_conns"`
	Forwards           []muxForwardSnapshotView `json:"forwards,omitzero"`
}

type detachedMuxResultView struct {
	OK             bool                `json:"ok"`
	Target         string              `json:"target"`
	MasterPID      uint32              `json:"master_pid,omitzero"`
	MasterSock     string              `json:"master_socket,omitzero"`
	ReusedExisting bool                `json:"reused_existing,omitzero"`
	Forwards       []forwardRecordView `json:"forwards,omitzero"`
}

// RenderMuxConnInfo 渲染 `-O conninfo` 与 `xops mux info` 的只读主连接元信息（支持文本与 `--json`）。
// 文本模式遵循 OpenSSH `-O` 规范英文键值输出契约。
func RenderMuxConnInfo(rt *clikit.Runtime, jsonOut bool, info engine.MuxConnInfo) int {
	userStr := ""
	if u, ok := info.User().Get(); ok {
		userStr = u.String()
	}
	persistStr := "no"
	if p := info.Persist(); !p.IsUnset() {
		persistStr = nonEmptyOr(p.String(), "no")
	}
	view := muxConnInfoView{
		OK:               true,
		MasterPID:        info.MasterPID(),
		Endpoint:         info.Endpoint().String(),
		User:             userStr,
		HopCount:         info.HopCount(),
		HopDigest:        info.HopDigest().String(),
		Uptime:           info.Uptime(),
		Idle:             info.Idle(),
		Persist:          persistStr,
		PersistRemaining: info.PersistRemaining(),
	}
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "master_pid: %d\n", view.MasterPID)
		_, _ = fmt.Fprintf(w, "endpoint: %s\n", view.Endpoint)
		if view.User != "" {
			_, _ = fmt.Fprintf(w, "user: %s\n", view.User)
		}
		_, _ = fmt.Fprintf(w, "hop_count: %d\n", view.HopCount)
		_, _ = fmt.Fprintf(w, "hop_digest: %s\n", view.HopDigest)
		_, _ = fmt.Fprintf(w, "uptime: %s\n", view.Uptime.String())
		_, _ = fmt.Fprintf(w, "idle: %s\n", view.Idle.String())
		_, _ = fmt.Fprintf(w, "persist: %s\n", view.Persist)
		if rem, ok := view.PersistRemaining.Get(); ok {
			_, _ = fmt.Fprintf(w, "persist_remaining: %s\n", rem.String())
		}
	})
}

// RenderMuxChannels 渲染 `-O channels` 与 `xops mux channels` 的活跃会话与转发通道快照（支持文本与 `--json`）。
// 文本模式遵循 OpenSSH `-O` 规范英文输出契约。
func RenderMuxChannels(rt *clikit.Runtime, jsonOut bool, snap engine.ActiveChannelSnapshot) int {
	rawForwards := snap.Forwards()
	forwards := make([]muxForwardSnapshotView, 0, len(rawForwards))
	for _, f := range rawForwards {
		if !f.IsValid() {
			continue
		}
		forwards = append(forwards, muxForwardSnapshotView{
			Direction:      f.Direction(),
			BindKind:       f.BindKind(),
			BindAddr:       f.BindAddr(),
			TargetKind:     f.TargetKind(),
			TargetAddr:     f.TargetAddr(),
			BoundAddr:      f.BoundAddr(),
			ActiveConns:    f.ActiveConns(),
			ReverseDynamic: f.IsReverseDynamic(),
		})
	}
	view := muxChannelsView{
		OK:                 true,
		ActiveSessions:     snap.ActiveSessions(),
		ActiveForwardConns: snap.ActiveForwardConns(),
		Forwards:           forwards,
	}
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "active_sessions: %d\n", view.ActiveSessions)
		_, _ = fmt.Fprintf(w, "active_forwards: %d (connections=%d)\n", len(view.Forwards), view.ActiveForwardConns)
		for _, f := range view.Forwards {
			target := formatForwardSnapshotTarget(f)
			_, _ = fmt.Fprintf(w, "  %s %s -> %s (conns=%d)\n", f.Direction, f.BoundAddr, target, f.ActiveConns)
		}
	})
}

func formatForwardSnapshotTarget(f muxForwardSnapshotView) string {
	if f.ReverseDynamic {
		return "socks5-reverse"
	}
	if f.TargetAddr != "" {
		return f.TargetAddr
	}
	return "socks5"
}

// RenderDetachedMuxResult 渲染 `-f` / `ForkAfterAuthentication` 跨进程后台脱离回执（支持 JSON 与本地化文本）。
func RenderDetachedMuxResult(rt *clikit.Runtime, jsonOut bool, target string, res clikit.DetachedMuxSpawnResult) int {
	fwds := make([]forwardRecordView, 0, len(res.Forwards))
	for _, f := range res.Forwards {
		fwds = append(fwds, forwardRecordView{
			Direction:  f.Direction,
			BindAddr:   f.BindAddr,
			TargetAddr: f.TargetAddr,
		})
	}
	view := detachedMuxResultView{
		OK:             true,
		Target:         target,
		MasterPID:      res.PID,
		MasterSock:     res.SocketPath,
		ReusedExisting: res.ReusedExisting,
		Forwards:       fwds,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		if res.SocketPath != "" {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHBackgroundStarted, i18n.Int("pid", int(res.PID)), i18n.BoundStr("socket", res.SocketPath)))
		} else {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHBackgroundForwards, i18n.Int("pid", int(res.PID)), i18n.Int("count", len(res.Forwards))))
		}
		for _, f := range res.Forwards {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHForwardListening, i18n.Str("direction", f.Direction.String()), i18n.BoundStr("bind", f.BindAddr), i18n.BoundStr("target", f.TargetAddr)))
		}
	})
}

// ReportLocalCommandResult 在本机 LocalCommand 非零退出时按 OpenSSH 语义输出本地化告警至 stderr。
func ReportLocalCommandResult(rt *clikit.Runtime, res engine.ProcessResult) {
	if !res.IsValid() || res.Succeeded() {
		return
	}
	rt.WriteErr(rt.Loc().T(i18n.KeyCLISSHLocalCommandWarn, i18n.BoundStr("status", FormatExitStatus(res.ExitStatus()))))
}

// FormatExitStatus 将封闭和类型 execution.ExitStatus 格式化为规范状态文本。
func FormatExitStatus(st execution.ExitStatus) string {
	switch v := st.(type) {
	case *execution.ExitCode:
		if code, ok := v.Code(); ok {
			return strconv.FormatInt(int64(code), 10)
		}
		return "unknown"
	case *execution.ExitSignal:
		if sig := v.Signal(); sig != "" {
			return "SIG" + sig
		}
		return "signal"
	case *execution.ExitUnknown:
		if v != nil && v.IsValid() && v.Reason() != "" {
			return v.Reason()
		}
		return "unknown"
	default:
		return "unknown"
	}
}
