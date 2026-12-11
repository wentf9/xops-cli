package sshfmt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	posixSignalExitBase = 128
	posixSIGINTNumber   = 2
	ExitInterrupted     = posixSignalExitBase + posixSIGINTNumber
)

func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Millisecond {
		ms := float64(d) / float64(time.Millisecond)
		if ms < 0.1 {
			return "0.1ms"
		}
		return fmt.Sprintf("%.1fms", ms)
	}
	if d < time.Second {
		ms := d.Round(time.Millisecond) / time.Millisecond
		if ms >= 1000 {
			return "1.0s"
		}
		return fmt.Sprintf("%dms", ms)
	}
	if d < time.Minute {
		sec := d.Round(100 * time.Millisecond).Seconds()
		if sec >= 60 {
			return "1m0s"
		}
		return fmt.Sprintf("%.1fs", sec)
	}
	rounded := d.Round(time.Second)
	if rounded < time.Hour {
		m := rounded / time.Minute
		s := (rounded % time.Minute) / time.Second
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := rounded / time.Hour
	m := (rounded % time.Hour) / time.Minute
	s := (rounded % time.Minute) / time.Second
	if s == 0 {
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dh%dm%ds", h, m, s)
}

type NodeLabelMap struct {
	mu     sync.RWMutex
	labels map[inventory.NodeID]string
}

func NewNodeLabelMap() *NodeLabelMap { return &NodeLabelMap{} }

func (m *NodeLabelMap) SetAll(labels map[inventory.NodeID]string) {
	if m == nil {
		return
	}
	cloned := make(map[inventory.NodeID]string, len(labels))
	for k, v := range labels {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cloned[k] = trimmed
		}
	}
	m.mu.Lock()
	m.labels = cloned
	m.mu.Unlock()
}

func (m *NodeLabelMap) Label(nodeID inventory.NodeID) string {
	if m != nil && nodeID.IsValid() {
		m.mu.RLock()
		lbl := m.labels[nodeID]
		m.mu.RUnlock()
		if lbl != "" {
			return lbl
		}
	}
	if nodeID.IsValid() {
		return nodeID.String()
	}
	return ""
}

func IsUserCanceledError(err error) bool {
	return err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, engine.ErrInteractionCanceled))
}

func FindLocalizedMessage(err error, target domi18n.MessageID) (msg domi18n.Message, ok bool) {
	if err == nil || !target.IsValid() {
		return msg, false
	}
	queue := []error{err}
	visited := 0
	for len(queue) > 0 && visited < 64 {
		cur := queue[0]
		queue = queue[1:]
		visited++
		if matched, found := matchNodeMessage(cur, target); found {
			return matched, true
		}
		queue = append(queue, domi18n.UnwrapDirect(cur)...)
	}
	return msg, false
}

func matchNodeMessage(err error, target domi18n.MessageID) (msg domi18n.Message, ok bool) {
	view, hasView := domi18n.InspectNode(err)
	if !hasView {
		return msg, false
	}
	if view.Message.IsValid() && view.Message.ID() == target {
		return view.Message, true
	}
	if view.Sentinel == nil {
		return msg, false
	}
	sv, sok := domi18n.InspectNode(view.Sentinel)
	if sok && sv.Message.IsValid() && sv.Message.ID() == target {
		return sv.Message, true
	}
	return msg, false
}

func FormatExecHumanHint(loc *i18n.Localizer, target, shellPath string, privNonInteractive bool, outcome execution.ExecutionOutcome, runErr error) (string, int, bool) {
	if runErr == nil {
		return "", 0, false
	}
	if domi18n.HasErrorID(runErr, domi18n.KeyExecutionCmdScriptUnsupported) {
		t := nonEmptyOr(strings.TrimSpace(target), "<target>")
		sh := nonEmptyOr(strings.TrimSpace(shellPath), "-")
		return loc.T(i18n.KeyCLIExecCmdScriptHint, i18n.BoundStr("target", t), i18n.BoundStr("shell", sh)), clikit.ExitUsage, true
	}
	if msg, ok := FindLocalizedMessage(runErr, domi18n.KeyExecutionPrivDialectUnsupported); ok {
		return loc.Render(msg), clikit.ExitSSHError, true
	}
	if privNonInteractive && !clikit.IsVaultLockedError(runErr) &&
		(domi18n.HasErrorID(runErr, domi18n.KeyPrivAuthRejected) ||
			domi18n.HasErrorID(runErr, domi18n.KeyPrivPasswordRequired) ||
			errors.Is(runErr, engine.ErrAuthFailed)) {
		return loc.T(i18n.KeyCLIExecPrivNonInteractiveHint), clikit.ExitSSHError, true
	}
	if IsUserCanceledError(runErr) {
		if outcome != nil && outcome.Kind() == execution.OutcomeKindUnknown {
			return loc.T(i18n.KeyCLIExecCanceledUnknown), ExitInterrupted, true
		}
		if outcome == nil || outcome.Kind() == execution.OutcomeKindNotStarted {
			return loc.T(domi18n.KeyCommonCanceled), ExitInterrupted, true
		}
	}
	return "", 0, false
}

func SanitizeHintTarget(target string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "host"
	}
	var b strings.Builder
	for i := range len(trimmed) {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
		if b.Len() >= 24 {
			break
		}
	}
	if s := strings.Trim(b.String(), "-."); s != "" {
		return s
	}
	return "host"
}

// ValidateControlSocketPathLen 预检字面控制套接字路径是否超宿主机 AF_UNIX sun_path 字节上限；含 OpenSSH `%` 令牌的模板须留待引擎展开后校验。
func ValidateControlSocketPathLen(
	rt *clikit.Runtime,
	jsonOut bool,
	target string,
	sockOpt algebraic.Option[pathalg.LocalSourcePath],
	cliOpts option.OptionLayer,
) int {
	raw := ""
	if sp, ok := sockOpt.Get(); ok {
		raw = sp.String()
	} else if cp := cliOpts.Control().Path(); cp.IsEnabled() {
		raw = cp.String()
	}
	maxBytes := engine.MaxControlSocketPathBytes()
	if raw == "" || strings.Contains(raw, "%") || maxBytes <= 0 || len(raw) <= maxBytes {
		return clikit.ExitOK
	}
	if jsonOut {
		err := i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxSocketTooLong, i18n.Int("length", len(raw)), i18n.Int("max", maxBytes))
		return rt.Fail(clikit.ExitUsage, true, err)
	}
	rt.WriteErr(rt.Loc().T(
		i18n.KeyCLIMuxSocketTooLongHint,
		i18n.Int("length", len(raw)),
		i18n.Int("max", maxBytes),
		i18n.BoundStr("hint_target", SanitizeHintTarget(target)),
	))
	return clikit.ExitUsage
}

func FailMuxError(rt *clikit.Runtime, jsonOut bool, target string, err error) int {
	if jsonOut {
		return rt.Fail(clikit.ExitSSHError, true, err)
	}
	loc := rt.Loc()
	if IsUserCanceledError(err) {
		rt.WriteErr(loc.T(domi18n.KeyCommonCanceled))
		return ExitInterrupted
	}
	if errors.Is(err, engine.ErrControlMasterDisabled) {
		rt.WriteErr(loc.T(
			i18n.KeyCLIMuxControlPathMissingHint,
			i18n.BoundStr("target", nonEmptyOr(strings.TrimSpace(target), "<target>")),
			i18n.BoundStr("hint_target", SanitizeHintTarget(target)),
		))
		return clikit.ExitSSHError
	}
	if domi18n.HasErrorID(err, domi18n.KeyCommonSizeLimit) && strings.Contains(err.Error(), "socket_path") {
		maxBytes := engine.MaxControlSocketPathBytes()
		rt.WriteErr(loc.T(
			i18n.KeyCLIMuxSocketTooLongHint,
			i18n.Int("length", maxBytes+1),
			i18n.Int("max", maxBytes),
			i18n.BoundStr("hint_target", SanitizeHintTarget(target)),
		))
		return clikit.ExitUsage
	}
	return rt.Fail(clikit.ExitSSHError, false, err)
}
