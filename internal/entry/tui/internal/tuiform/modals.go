package tuiform

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ConfirmModal struct {
	active     bool
	nodeIDs    []string
	isHost     bool
	submitting bool
	err        error
}

func (c *ConfirmModal) Open(nodeID string) {
	c.OpenNodes([]string{nodeID})
}

func (c *ConfirmModal) OpenNodes(nodeIDs []string) {
	cleaned := make([]string, 0, len(nodeIDs))
	seen := make(map[string]bool, len(nodeIDs))
	for _, raw := range nodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		cleaned = append(cleaned, id)
	}
	if len(cleaned) == 0 {
		*c = ConfirmModal{}
		return
	}
	*c = ConfirmModal{active: true, nodeIDs: cleaned}
}

func (c *ConfirmModal) OpenHost(hostID string) {
	id := strings.TrimSpace(hostID)
	if id == "" {
		*c = ConfirmModal{}
		return
	}
	*c = ConfirmModal{active: true, nodeIDs: []string{id}, isHost: true}
}

func (c *ConfirmModal) Close() {
	c.active = false
	c.submitting = false
	c.err = nil
}

func (c *ConfirmModal) Active() bool { return c != nil && c.active }
func (c *ConfirmModal) NodeID() string {
	if c == nil || len(c.nodeIDs) == 0 {
		return ""
	}
	return c.nodeIDs[0]
}
func (c *ConfirmModal) NodeIDs() []string { return slices.Clone(c.nodeIDs) }
func (c *ConfirmModal) IsBatch() bool     { return c != nil && !c.isHost && len(c.nodeIDs) > 1 }
func (c *ConfirmModal) IsHost() bool      { return c != nil && c.isHost }
func (c *ConfirmModal) Submitting() bool  { return c != nil && c.submitting }
func (c *ConfirmModal) Err() error        { return c.err }

func FormatTargetPreview(ids []string, maxShow int) string {
	if len(ids) == 0 {
		return ""
	}
	if maxShow <= 0 || len(ids) <= maxShow {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s, ... (+%d)", strings.Join(ids[:maxShow], ", "), len(ids)-maxShow)
}

func (c *ConfirmModal) SetResult(err error) {
	c.submitting = false
	if err == nil {
		c.Close()
		return
	}
	c.err = err
}

func (c *ConfirmModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !c.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc", "n", "N":
		c.Close()
		return ModalCanceled
	case "y", "Y", "enter":
		if c.submitting {
			return ModalNone
		}
		c.submitting = true
		c.err = nil
		return ModalSubmitted
	default:
		return ModalNone
	}
}

type BatchTagFocus uint8

const (
	BatchTagFocusAdd BatchTagFocus = iota
	BatchTagFocusRemove
)

type BatchTagModal struct {
	active        bool
	nodeIDs       []string
	focus         BatchTagFocus
	addBuf        termkit.LineBuf
	removeBuf     termkit.LineBuf
	addOptions    []OptionChoice
	removeOptions []OptionChoice
	addCursor     int
	removeCursor  int
	submitting    bool
	err           error
}

func (b *BatchTagModal) Open(nodeIDs []string) {
	b.OpenWithOptions(nodeIDs, nil, nil)
}

func (b *BatchTagModal) OpenWithOptions(nodeIDs []string, addOptions, removeOptions []OptionChoice) {
	*b = BatchTagModal{
		active:        true,
		nodeIDs:       slices.Clone(nodeIDs),
		addBuf:        termkit.NewLineBuf(maxFormFieldRunes),
		removeBuf:     termkit.NewLineBuf(maxFormFieldRunes),
		addOptions:    cloneOptionChoices(addOptions),
		removeOptions: cloneOptionChoices(removeOptions),
	}
}

func (b *BatchTagModal) Close() {
	b.active = false
	b.submitting = false
	b.err = nil
}

func (b *BatchTagModal) Active() bool         { return b != nil && b.active }
func (b *BatchTagModal) NodeIDs() []string    { return slices.Clone(b.nodeIDs) }
func (b *BatchTagModal) Focus() BatchTagFocus { return b.focus }
func (b *BatchTagModal) AddText() string      { return b.addBuf.Text() }
func (b *BatchTagModal) RemoveText() string   { return b.removeBuf.Text() }
func (b *BatchTagModal) Submitting() bool     { return b != nil && b.submitting }
func (b *BatchTagModal) Err() error           { return b.err }

func (b *BatchTagModal) rawActiveOptions() []OptionChoice {
	if b == nil {
		return nil
	}
	if b.focus == BatchTagFocusAdd {
		return b.addOptions
	}
	return b.removeOptions
}

func (b *BatchTagModal) activeCursorPtr() *int {
	if b.focus == BatchTagFocusAdd {
		return &b.addCursor
	}
	return &b.removeCursor
}

func (b *BatchTagModal) AllActiveOptions() []OptionChoice {
	return cloneOptionChoices(b.rawActiveOptions())
}

func (b *BatchTagModal) VisibleOptions() []OptionChoice {
	if b == nil || !b.active {
		return nil
	}
	rawOpts := b.rawActiveOptions()
	if len(rawOpts) == 0 {
		return nil
	}
	return filterOptionChoices(rawOpts, csvActiveFilterToken(b.activeBuf().Text(), rawOpts))
}

func (b *BatchTagModal) OptionCursor() int {
	if b == nil || !b.active {
		return 0
	}
	return ClampIndex(*b.activeCursorPtr(), len(b.VisibleOptions()))
}

func (b *BatchTagModal) IsOptionSelected(val string) bool {
	if b == nil || !b.active {
		return false
	}
	return csvHasToken(b.activeBuf().Text(), val)
}

func (b *BatchTagModal) CursorCol() int {
	if b == nil || !b.active {
		return 0
	}
	cp := *b.activeBuf()
	_, col := cp.VisibleWindow(0)
	return col
}

func (b *BatchTagModal) Viewport(maxCols int) (visible string, cursorCol int) {
	if b == nil || !b.active {
		return "", 0
	}
	cp := *b.activeBuf()
	return cp.VisibleWindow(maxCols)
}

func (b *BatchTagModal) AddViewport(maxCols int) (visible string, cursorCol int) {
	if b == nil {
		return "", 0
	}
	cp := b.addBuf
	return cp.VisibleWindow(maxCols)
}

func (b *BatchTagModal) RemoveViewport(maxCols int) (visible string, cursorCol int) {
	if b == nil {
		return "", 0
	}
	cp := b.removeBuf
	return cp.VisibleWindow(maxCols)
}

func (b *BatchTagModal) HandlePaste(text string) bool {
	if !b.active {
		return false
	}
	prevFilter := csvActiveFilterToken(b.activeBuf().Text(), b.rawActiveOptions())
	if b.activeBuf().InsertPaste(text) {
		b.err = nil
		b.syncCursorAfterEdit(prevFilter)
		return true
	}
	return false
}

func (b *BatchTagModal) activeBuf() *termkit.LineBuf {
	if b.focus == BatchTagFocusAdd {
		return &b.addBuf
	}
	return &b.removeBuf
}

func (b *BatchTagModal) SetResult(err error) {
	b.submitting = false
	if err == nil {
		b.Close()
		return
	}
	b.err = err
}

func (b *BatchTagModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !b.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		b.Close()
		return ModalCanceled
	case "tab", "shift+tab":
		b.toggleFocus()
		return ModalNone
	case "up", "ctrl+p":
		if b.stepOptionCursor(-1) {
			return ModalNone
		}
		if msg.String() == "up" {
			b.toggleFocus()
		}
		return ModalNone
	case "down", "ctrl+n":
		if b.stepOptionCursor(1) {
			return ModalNone
		}
		if msg.String() == "down" {
			b.toggleFocus()
		}
		return ModalNone
	case "enter", "ctrl+s":
		if b.submitting {
			return ModalNone
		}
		return ModalSubmitted
	default:
		b.editActiveField(msg)
		return ModalNone
	}
}

func (b *BatchTagModal) toggleFocus() {
	if b.focus == BatchTagFocusAdd {
		b.focus = BatchTagFocusRemove
	} else {
		b.focus = BatchTagFocusAdd
	}
}

func (b *BatchTagModal) stepOptionCursor(delta int) bool {
	vis := b.VisibleOptions()
	if len(vis) == 0 {
		return false
	}
	ptr := b.activeCursorPtr()
	*ptr = ClampIndex(ClampIndex(*ptr, len(vis))+delta, len(vis))
	return true
}

func (b *BatchTagModal) editActiveField(msg tea.KeyPressMsg) {
	if isSpaceKey(msg) {
		b.toggleHighlightedOption()
		return
	}
	prevFilter := csvActiveFilterToken(b.activeBuf().Text(), b.rawActiveOptions())
	if EditLineBuf(b.activeBuf(), msg) {
		b.err = nil
		b.syncCursorAfterEdit(prevFilter)
	}
}

func (b *BatchTagModal) toggleHighlightedOption() {
	vis := b.VisibleOptions()
	if len(vis) == 0 {
		return
	}
	ptr := b.activeCursorPtr()
	chosen := vis[ClampIndex(*ptr, len(vis))].Value
	if changed, _ := toggleCSVOption(b.activeBuf(), chosen, b.rawActiveOptions(), 0); changed {
		b.err = nil
		nextVis := b.VisibleOptions()
		if idx := indexOfOptionValue(nextVis, chosen); idx >= 0 {
			*ptr = idx
		} else {
			*ptr = ClampIndex(*ptr, len(nextVis))
		}
	}
}

func (b *BatchTagModal) syncCursorAfterEdit(prevFilter string) {
	rawOpts := b.rawActiveOptions()
	nextFilter := csvActiveFilterToken(b.activeBuf().Text(), rawOpts)
	ptr := b.activeCursorPtr()
	if nextFilter != prevFilter {
		*ptr = 0
	}
	*ptr = ClampIndex(*ptr, len(b.VisibleOptions()))
}

func (b *BatchTagModal) ParseChanges() (addTags, removeTags []inventory.Tag, err error) {
	addTags, err = ParseTags(SplitCSV(b.addBuf.Text()))
	if err != nil {
		b.err = i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
		return nil, nil, b.err
	}
	removeTags, err = ParseTags(SplitCSV(b.removeBuf.Text()))
	if err != nil {
		b.err = i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
		return nil, nil, b.err
	}
	if len(addTags) == 0 && len(removeTags) == 0 {
		b.err = i18n.E(i18n.KeyTUIErrBatchTagEmpty)
		return nil, nil, b.err
	}
	b.submitting = true
	b.err = nil
	return addTags, removeTags, nil
}

type LogSourceMode uint8

const (
	LogSourceManualPath LogSourceMode = iota
	LogSourceDockerContainer
)

type LogSourceModal struct {
	active        bool
	target        string
	mode          LogSourceMode
	pathBuf       termkit.LineBuf
	containers    []engine.DockerContainerSummary
	selectedIdx   int
	dockerLoading bool
	dockerLoaded  bool
	err           error
}

func (l *LogSourceModal) Open(target, defaultPath string, mode LogSourceMode) {
	pathVal := strings.TrimSpace(defaultPath)
	if pathVal == "" {
		pathVal = "/var/log/syslog"
	}
	pb := termkit.NewLineBuf(maxFormFieldRunes)
	pb.SetText(pathVal)
	*l = LogSourceModal{
		active:  true,
		target:  strings.TrimSpace(target),
		mode:    mode,
		pathBuf: pb,
	}
}

func (l *LogSourceModal) Close() {
	l.active = false
	l.dockerLoading = false
	l.err = nil
}

func (l *LogSourceModal) Active() bool        { return l != nil && l.active }
func (l *LogSourceModal) Target() string      { return l.target }
func (l *LogSourceModal) Mode() LogSourceMode { return l.mode }
func (l *LogSourceModal) PathInput() string   { return l.pathBuf.Text() }
func (l *LogSourceModal) Containers() []engine.DockerContainerSummary {
	return slices.Clone(l.containers)
}
func (l *LogSourceModal) SelectedIdx() int    { return l.selectedIdx }
func (l *LogSourceModal) DockerLoading() bool { return l != nil && l.dockerLoading }
func (l *LogSourceModal) DockerLoaded() bool  { return l != nil && l.dockerLoaded }
func (l *LogSourceModal) Err() error          { return l.err }

func (l *LogSourceModal) CursorCol() int {
	if l == nil || !l.active || l.mode != LogSourceManualPath {
		return 0
	}
	cp := l.pathBuf
	_, col := cp.VisibleWindow(0)
	return col
}

func (l *LogSourceModal) Viewport(maxCols int) (visible string, cursorCol int) {
	if l == nil || !l.active || l.mode != LogSourceManualPath {
		return "", 0
	}
	cp := l.pathBuf
	return cp.VisibleWindow(maxCols)
}

func (l *LogSourceModal) HandlePaste(text string) bool {
	if !l.active || l.mode != LogSourceManualPath {
		return false
	}
	if l.pathBuf.InsertPaste(text) {
		l.err = nil
		return true
	}
	return false
}

func (l *LogSourceModal) MarkDockerLoading() {
	l.dockerLoading = true
	l.err = nil
}

func (l *LogSourceModal) SetDockerResult(containers []engine.DockerContainerSummary, err error) {
	l.dockerLoading = false
	if err != nil {
		l.err = err
		return
	}
	l.dockerLoaded = true
	l.containers = slices.Clone(containers)
	l.selectedIdx = ClampIndex(l.selectedIdx, len(l.containers))
	l.err = nil
}

func (l *LogSourceModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !l.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		l.Close()
		return ModalCanceled
	case "tab", "shift+tab":
		return l.toggleTab()
	case "enter":
		return ModalSubmitted
	default:
		return l.handleModeKey(msg)
	}
}

func (l *LogSourceModal) toggleTab() ModalOutcome {
	l.err = nil
	if l.mode == LogSourceManualPath {
		l.mode = LogSourceDockerContainer
		if !l.dockerLoaded && !l.dockerLoading {
			l.dockerLoading = true
			return ModalReloadDocker
		}
		return ModalNone
	}
	l.mode = LogSourceManualPath
	return ModalNone
}

func (l *LogSourceModal) handleModeKey(msg tea.KeyPressMsg) ModalOutcome {
	if l.mode == LogSourceDockerContainer {
		switch msg.String() {
		case "up", "k":
			l.selectedIdx = ClampIndex(l.selectedIdx-1, len(l.containers))
		case "down", "j":
			l.selectedIdx = ClampIndex(l.selectedIdx+1, len(l.containers))
		case "r":
			if !l.dockerLoading {
				l.dockerLoading = true
				l.err = nil
				return ModalReloadDocker
			}
		}
		return ModalNone
	}
	if EditLineBuf(&l.pathBuf, msg) {
		l.err = nil
	}
	return ModalNone
}

func (l *LogSourceModal) BuildTarget() (engine.LogTarget, string, error) {
	var zeroTarget engine.LogTarget
	if l.mode == LogSourceDockerContainer {
		if len(l.containers) == 0 || l.selectedIdx < 0 || l.selectedIdx >= len(l.containers) {
			l.err = i18n.E(i18n.KeyTUIErrLogSourceInvalid)
			return zeroTarget, "", l.err
		}
		name := l.containers[l.selectedIdx].Name
		target, err := engine.NewDockerLogTarget(name)
		if err != nil {
			l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
			return zeroTarget, "", l.err
		}
		return target, "docker:" + name, nil
	}
	rp, err := pathalg.ParseRemotePath(strings.TrimSpace(l.pathBuf.Text()))
	if err != nil {
		l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
		return zeroTarget, "", l.err
	}
	target, err := engine.NewFileLogTarget(rp)
	if err != nil {
		l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
		return zeroTarget, "", l.err
	}
	return target, rp.String(), nil
}
