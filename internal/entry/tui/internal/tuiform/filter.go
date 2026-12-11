package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

type FilterKeyOutcome uint8

const (
	FilterKeyEdited FilterKeyOutcome = iota
	FilterKeyCanceled
	FilterKeyApplied
)

type FilterBar struct {
	active bool
	inited bool
	buf    termkit.LineBuf
}

func NewFilterBar() FilterBar {
	return FilterBar{
		inited: true,
		buf:    termkit.NewLineBuf(maxFormFieldRunes),
	}
}

func (f *FilterBar) ensureInit() {
	if f.inited {
		return
	}
	cur := f.buf.Text()
	f.buf = termkit.NewLineBuf(maxFormFieldRunes)
	if cur != "" {
		f.buf.SetText(cur)
	}
	f.inited = true
}

func (f *FilterBar) Active() bool { return f != nil && f.active }

func (f *FilterBar) Query() string {
	if f == nil {
		return ""
	}
	return f.buf.Text()
}

func (f *FilterBar) Activate() {
	f.ensureInit()
	f.active = true
	f.buf.MoveEnd()
}

func (f *FilterBar) Clear() {
	f.buf.Clear()
	f.active = false
}

func (f *FilterBar) HandleKey(msg tea.KeyPressMsg) FilterKeyOutcome {
	if !f.active {
		return FilterKeyEdited
	}
	switch msg.String() {
	case "esc":
		f.Clear()
		return FilterKeyCanceled
	case "enter":
		f.active = false
		return FilterKeyApplied
	default:
		f.ensureInit()
		EditLineBuf(&f.buf, msg)
		return FilterKeyEdited
	}
}

func (f *FilterBar) HandlePaste(text string) bool {
	if !f.active {
		return false
	}
	f.ensureInit()
	return f.buf.InsertPaste(text)
}

func (f *FilterBar) CursorCol() int {
	if f == nil {
		return 0
	}
	cp := f.buf
	_, col := cp.VisibleWindow(0)
	return col
}

func (f *FilterBar) Viewport(maxCols int) (visible string, cursorCol int) {
	if f == nil {
		return "", 0
	}
	cp := f.buf
	return cp.VisibleWindow(maxCols)
}

func FilterHosts(hosts []HostItem, query string) []HostItem {
	if strings.TrimSpace(query) == "" {
		return hosts
	}
	out := make([]HostItem, 0, len(hosts))
	for _, h := range hosts {
		if h.MatchesFilter(query) {
			out = append(out, h)
		}
	}
	return out
}

func FindInitialHostIndex(hosts []HostItem, target string) int {
	wantHP := parseHostPortOpt(target)
	wantHost := parseCanonicalHostOpt(target)
	matchers := []func(HostItem) bool{
		func(h HostItem) bool { return h.NodeID == target },
		func(h HostItem) bool { return slices.Contains(h.Aliases, target) },
		func(h HostItem) bool { return h.HostID == target },
		func(h HostItem) bool { return slices.Contains(h.HostAliases, target) },
		func(h HostItem) bool { return endpointHostPortMatches(h, target, wantHP) },
		func(h HostItem) bool { return endpointHostMatches(h.Endpoint, wantHost) },
	}
	for _, match := range matchers {
		if idx := slices.IndexFunc(hosts, match); idx >= 0 {
			return idx
		}
	}
	return -1
}

func endpointHostPortMatches(h HostItem, target string, wantHP algebraic.Option[netaddr.HostPort]) bool {
	if h.Endpoint == target || h.TargetSpec == target {
		return true
	}
	hp, ok := wantHP.Get()
	if !ok {
		return false
	}
	if ep, epOK := parseEndpointOpt(h.Endpoint).Get(); epOK && ep.HostPort().Equal(hp) {
		return true
	}
	if tsEP, tsOK := parseEndpointOpt(h.TargetSpec).Get(); tsOK && tsEP.HostPort().Equal(hp) {
		return true
	}
	return false
}

func endpointHostMatches(endpoint string, wantHost algebraic.Option[netaddr.CanonicalHost]) bool {
	ch, ok := wantHost.Get()
	if !ok {
		return false
	}
	ep, epOK := parseEndpointOpt(endpoint).Get()
	return epOK && ep.Host().Equal(ch)
}

func parseEndpointOpt(raw string) algebraic.Option[netaddr.Endpoint] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.Endpoint]()
	}
	ep, err := netaddr.ParseEndpoint(s)
	if err != nil {
		return algebraic.None[netaddr.Endpoint]()
	}
	return algebraic.Some(ep)
}

func parseHostPortOpt(raw string) algebraic.Option[netaddr.HostPort] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.HostPort]()
	}
	hp, err := netaddr.ParseHostPort(s)
	if err != nil {
		return algebraic.None[netaddr.HostPort]()
	}
	return algebraic.Some(hp)
}

func parseCanonicalHostOpt(raw string) algebraic.Option[netaddr.CanonicalHost] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	ch, err := netaddr.ParseCanonicalHost(s)
	if err != nil {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	return algebraic.Some(ch)
}

func endpointsInputEqual(a, b string) bool {
	epA, okA := parseEndpointOpt(a).Get()
	epB, okB := parseEndpointOpt(b).Get()
	if okA && okB {
		return epA.Equal(epB)
	}
	if okA != okB {
		return false
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

func formatProbeEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if ep, ok := parseEndpointOpt(trimmed).Get(); ok {
		return ep.String()
	}
	return trimmed
}

func ToggleSelectAllVisible(selected map[string]bool, visible []HostItem) bool {
	allSelected, managedCount := true, 0
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		managedCount++
		if !selected[h.NodeID] {
			allSelected = false
		}
	}
	if managedCount == 0 {
		return false
	}
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		if allSelected {
			delete(selected, h.NodeID)
		} else {
			selected[h.NodeID] = true
		}
	}
	return true
}

func InvertVisibleSelection(selected map[string]bool, visible []HostItem) {
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		if selected[h.NodeID] {
			delete(selected, h.NodeID)
		} else {
			selected[h.NodeID] = true
		}
	}
}

func PruneSelectionMap(selected map[string]bool, hosts []HostItem) {
	if len(selected) == 0 {
		return
	}
	present := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h.CanMutate() {
			present[h.NodeID] = true
		}
	}
	for id := range selected {
		if !present[id] {
			delete(selected, id)
		}
	}
}

func FilterLogs(logs []engine.LogEntry, query string) []engine.LogEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return logs
	}
	out := make([]engine.LogEntry, 0, len(logs))
	for _, l := range logs {
		clean := SanitizeLogLine(l.Data)
		if strings.Contains(strings.ToLower(clean), q) || strings.Contains(strings.ToLower(l.NodeID), q) {
			out = append(out, l)
		}
	}
	return out
}

func ClampIndex(idx, total int) int {
	if total <= 0 {
		return 0
	}
	return min(max(idx, 0), total-1)
}

func VisibleWindow(cursor, total, maxRows int) (int, int) {
	if total <= maxRows {
		return 0, total
	}
	start := max(cursor-maxRows/2, 0)
	if start+maxRows > total {
		start = total - maxRows
	}
	return start, start + maxRows
}
