package sshfmt

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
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

// RenderMuxConnInfo 保持 OpenSSH `-O` 规范纯英文零 ANSI 键值契约（区别于人类双语视图 RenderMuxConnInfoHuman）。
func RenderMuxConnInfo(rt *clikit.Runtime, jsonOut bool, info engine.MuxConnInfo) int {
	return renderMuxConnInfo(rt, jsonOut, info, false)
}

func RenderMuxConnInfoHuman(rt *clikit.Runtime, jsonOut bool, info engine.MuxConnInfo) int {
	return renderMuxConnInfo(rt, jsonOut, info, true)
}

func renderMuxConnInfo(rt *clikit.Runtime, jsonOut bool, info engine.MuxConnInfo, human bool) int {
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
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		if human {
			writeMuxConnInfoHuman(w, loc, rt.StdoutStyle(false), view)
			return
		}
		writeMuxConnInfoOpenSSH(w, view)
	})
}

func writeMuxConnInfoOpenSSH(w io.Writer, view muxConnInfoView) {
	_, _ = fmt.Fprintf(w, "master_pid: %d\n", view.MasterPID)
	_, _ = fmt.Fprintf(w, "endpoint: %s\n", view.Endpoint)
	if view.User != "" {
		_, _ = fmt.Fprintf(w, "user: %s\n", view.User)
	}
	_, _ = fmt.Fprintf(w, "hop_count: %d\n", view.HopCount)
	_, _ = fmt.Fprintf(w, "hop_digest: %s\n", view.HopDigest)
	_, _ = fmt.Fprintf(w, "uptime: %s\n", FormatDuration(view.Uptime.Std()))
	_, _ = fmt.Fprintf(w, "idle: %s\n", FormatDuration(view.Idle.Std()))
	_, _ = fmt.Fprintf(w, "persist: %s\n", view.Persist)
	if rem, ok := view.PersistRemaining.Get(); ok {
		_, _ = fmt.Fprintf(w, "persist_remaining: %s\n", FormatDuration(rem.Std()))
	}
}

func writeMuxConnInfoHuman(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, view muxConnInfoView) {
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoPID, "pid", strconv.FormatUint(uint64(view.MasterPID), 10), termstyle.RoleNone)
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoEndpoint, "endpoint", view.Endpoint, termstyle.RoleAccent)
	if view.User != "" {
		writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoUser, "user", view.User, termstyle.RoleNone)
	}
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoHops, "hops", strconv.FormatUint(uint64(view.HopCount), 10), termstyle.RoleNone)
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoDigest, "digest", view.HopDigest, termstyle.RoleMuted)
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoUptime, "duration", FormatDuration(view.Uptime.Std()), termstyle.RoleMuted)
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoIdle, "duration", FormatDuration(view.Idle.Std()), termstyle.RoleMuted)
	persistRole := termstyle.RoleSuccess
	if strings.EqualFold(view.Persist, "no") {
		persistRole = termstyle.RoleMuted
	}
	writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoPersist, "persist", view.Persist, persistRole)
	if rem, ok := view.PersistRemaining.Get(); ok {
		writeMuxInfoRow(w, loc, st, i18n.KeyCLIMuxInfoPersistRem, "duration", FormatDuration(rem.Std()), termstyle.RoleMuted)
	}
}

func writeMuxInfoRow(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, id domi18n.MessageID, key, rawVal string, valRole termstyle.Role) {
	val := styleUntrustedParam(st, valRole, rawVal)
	if !st.Enabled() {
		_, _ = fmt.Fprintln(w, loc.T(id, i18n.BoundStr(key, val)))
		return
	}
	_, _ = fmt.Fprintln(w, renderStyledPrefixTemplate(loc, st, id, key, val, termstyle.RoleLabel))
}

// RenderMuxChannels 保持 OpenSSH `-O` 规范纯英文零 ANSI 契约（区别于人类双语视图 RenderMuxChannelsHuman）。
func RenderMuxChannels(rt *clikit.Runtime, jsonOut bool, snap engine.ActiveChannelSnapshot) int {
	return renderMuxChannels(rt, jsonOut, snap, false)
}

func RenderMuxChannelsHuman(rt *clikit.Runtime, jsonOut bool, snap engine.ActiveChannelSnapshot) int {
	return renderMuxChannels(rt, jsonOut, snap, true)
}

func renderMuxChannels(rt *clikit.Runtime, jsonOut bool, snap engine.ActiveChannelSnapshot, human bool) int {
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
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		if human {
			writeMuxChannelsHuman(w, loc, rt.StdoutStyle(false), view)
			return
		}
		_, _ = fmt.Fprintf(w, "active_sessions: %d\n", view.ActiveSessions)
		_, _ = fmt.Fprintf(w, "active_forwards: %d (connections=%d)\n", len(view.Forwards), view.ActiveForwardConns)
		for _, f := range view.Forwards {
			target := formatForwardSnapshotTarget(f)
			_, _ = fmt.Fprintf(w, "  %s %s -> %s (conns=%d)\n", f.Direction, f.BoundAddr, target, f.ActiveConns)
		}
	})
}

func writeMuxChannelsHuman(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, view muxChannelsView) {
	sessCount := styledChannelCount(st, uint64(view.ActiveSessions), termstyle.RoleSuccess)
	fwdCount := styledChannelCount(st, uint64(len(view.Forwards)), termstyle.RoleSuccess)
	totalConns := styledChannelCount(st, view.ActiveForwardConns, termstyle.RoleAccent)
	if st.Enabled() {
		_, _ = fmt.Fprintln(w, renderStyledPrefixTemplate(loc, st, i18n.KeyCLIMuxChannelsSessions, "count", sessCount, termstyle.RoleHeading))
		_, _ = fmt.Fprintln(w, renderStyledPrefixTemplate(loc, st, i18n.KeyCLIMuxChannelsForwards, "count", fwdCount, termstyle.RoleHeading, i18n.Str("conns", totalConns)))
	} else {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIMuxChannelsSessions, i18n.Str("count", sessCount)))
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIMuxChannelsForwards, i18n.Str("count", fwdCount), i18n.Str("conns", totalConns)))
	}
	for _, f := range view.Forwards {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIMuxChannelsForwardRow,
			i18n.Str("direction", styleUntrustedParam(st, termstyle.RoleSuccess, f.Direction)),
			i18n.BoundStr("bind", styleUntrustedParam(st, termstyle.RoleAccent, f.BoundAddr)),
			i18n.BoundStr("target", styleUntrustedParam(st, termstyle.RoleAccent, formatForwardSnapshotTarget(f))),
			i18n.Str("conns", styledChannelCount(st, uint64(f.ActiveConns), termstyle.RoleAccent)),
		))
	}
}

func styledChannelCount(st termstyle.Styler, n uint64, nonzeroRole termstyle.Role) string {
	s := strconv.FormatUint(n, 10)
	if n == 0 {
		return st.Muted(s)
	}
	return st.Paint(nonzeroRole, s)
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
		st := rt.StdoutStyle(false)
		pidText := st.Success(strconv.FormatUint(uint64(res.PID), 10))
		if res.SocketPath != "" {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLISSHBackgroundStarted,
				i18n.Str("pid", pidText),
				i18n.BoundStr("socket", styleUntrustedParam(st, termstyle.RoleAccent, res.SocketPath)),
			))
		} else {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLISSHBackgroundForwards,
				i18n.Str("pid", pidText),
				i18n.Int("count", len(res.Forwards)),
			))
		}
		for _, f := range res.Forwards {
			_, _ = fmt.Fprintln(w, formatForwardListeningLine(loc, st, f.Direction, f.BindAddr, f.TargetAddr))
		}
	})
}

func ReportLocalCommandResult(rt *clikit.Runtime, res engine.ProcessResult) {
	if !res.IsValid() || res.Succeeded() {
		return
	}
	rt.WriteWarn(rt.Loc().T(i18n.KeyCLISSHLocalCommandWarn, i18n.BoundStr("status", FormatExitStatus(res.ExitStatus()))))
}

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
