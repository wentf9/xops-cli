package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ProfileBatchFocus uint8

const (
	ProfileBatchFocusProfiles ProfileBatchFocus = iota
	ProfileBatchFocusClearIdentity
	ProfileBatchFocusMode
)

type ProfileBatchModal struct {
	active        bool
	nodeIDs       []string
	focus         ProfileBatchFocus
	profilesBuf   termkit.LineBuf
	attachOptions []OptionChoice
	detachOptions []OptionChoice
	optionCursor  int
	clearIdentity bool
	isDetach      bool
	submitting    bool
	err           error
}

func (p *ProfileBatchModal) Open(nodeIDs []string) {
	p.OpenWithOptions(nodeIDs, nil, nil)
}

func (p *ProfileBatchModal) OpenWithOptions(nodeIDs []string, attachOptions, detachOptions []OptionChoice) {
	*p = ProfileBatchModal{
		active:        true,
		nodeIDs:       slices.Clone(nodeIDs),
		profilesBuf:   termkit.NewLineBuf(maxFormFieldRunes),
		attachOptions: cloneOptionChoices(attachOptions),
		detachOptions: cloneOptionChoices(detachOptions),
	}
}

func (p *ProfileBatchModal) Close() {
	p.active = false
	p.submitting = false
	p.err = nil
}

func (p *ProfileBatchModal) Active() bool             { return p != nil && p.active }
func (p *ProfileBatchModal) NodeIDs() []string        { return slices.Clone(p.nodeIDs) }
func (p *ProfileBatchModal) Focus() ProfileBatchFocus { return p.focus }
func (p *ProfileBatchModal) ProfilesText() string     { return p.profilesBuf.Text() }
func (p *ProfileBatchModal) ClearIdentity() bool      { return p != nil && !p.isDetach && p.clearIdentity }
func (p *ProfileBatchModal) IsDetach() bool           { return p != nil && p.isDetach }
func (p *ProfileBatchModal) Submitting() bool         { return p != nil && p.submitting }
func (p *ProfileBatchModal) Err() error               { return p.err }

func (p *ProfileBatchModal) rawActiveOptions() []OptionChoice {
	if p == nil {
		return nil
	}
	if p.isDetach {
		return p.detachOptions
	}
	return p.attachOptions
}

func (p *ProfileBatchModal) AllActiveOptions() []OptionChoice {
	return cloneOptionChoices(p.rawActiveOptions())
}

func (p *ProfileBatchModal) VisibleOptions() []OptionChoice {
	if p == nil || !p.active {
		return nil
	}
	rawOpts := p.rawActiveOptions()
	if len(rawOpts) == 0 {
		return nil
	}
	return filterOptionChoices(rawOpts, csvActiveFilterToken(p.profilesBuf.Text(), rawOpts))
}

func (p *ProfileBatchModal) OptionCursor() int {
	if p == nil || !p.active {
		return 0
	}
	return ClampIndex(p.optionCursor, len(p.VisibleOptions()))
}

func (p *ProfileBatchModal) IsOptionSelected(val string) bool {
	if p == nil || !p.active {
		return false
	}
	return csvHasToken(p.profilesBuf.Text(), val)
}

func (p *ProfileBatchModal) CursorCol() int {
	if p == nil || !p.active || p.focus != ProfileBatchFocusProfiles {
		return 0
	}
	cp := p.profilesBuf
	_, col := cp.VisibleWindow(0)
	return col
}

func (p *ProfileBatchModal) ProfilesViewport(maxCols int) (visible string, cursorCol int) {
	if p == nil {
		return "", 0
	}
	cp := p.profilesBuf
	return cp.VisibleWindow(maxCols)
}

func (p *ProfileBatchModal) HandlePaste(text string) bool {
	if !p.active || p.focus != ProfileBatchFocusProfiles {
		return false
	}
	prevFilter := csvActiveFilterToken(p.profilesBuf.Text(), p.rawActiveOptions())
	if p.profilesBuf.InsertPaste(text) {
		p.err = nil
		p.syncOptionCursorAfterEdit(prevFilter)
		return true
	}
	return false
}

func (p *ProfileBatchModal) SetResult(err error) {
	p.submitting = false
	if err == nil {
		p.Close()
		return
	}
	p.err = err
}

func (p *ProfileBatchModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !p.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		p.Close()
		return ModalCanceled
	case "tab":
		p.stepFocus(1)
		return ModalNone
	case "shift+tab":
		p.stepFocus(-1)
		return ModalNone
	case "down", "ctrl+n":
		if p.focus == ProfileBatchFocusProfiles && p.stepOptionCursor(1) {
			return ModalNone
		}
		if msg.String() == "down" {
			p.stepFocus(1)
		}
		return ModalNone
	case "up", "ctrl+p":
		if p.focus == ProfileBatchFocusProfiles && p.stepOptionCursor(-1) {
			return ModalNone
		}
		if msg.String() == "up" {
			p.stepFocus(-1)
		}
		return ModalNone
	case "enter", "ctrl+s":
		if p.submitting {
			return ModalNone
		}
		return ModalSubmitted
	default:
		p.editFocusedField(msg)
		return ModalNone
	}
}

func (p *ProfileBatchModal) stepOptionCursor(delta int) bool {
	vis := p.VisibleOptions()
	if len(vis) == 0 {
		return false
	}
	p.optionCursor = ClampIndex(ClampIndex(p.optionCursor, len(vis))+delta, len(vis))
	return true
}

func (p *ProfileBatchModal) stepFocus(delta int) {
	if p.isDetach {
		if p.focus == ProfileBatchFocusProfiles {
			p.focus = ProfileBatchFocusMode
		} else {
			p.focus = ProfileBatchFocusProfiles
		}
		return
	}
	order := [...]ProfileBatchFocus{
		ProfileBatchFocusProfiles,
		ProfileBatchFocusClearIdentity,
		ProfileBatchFocusMode,
	}
	idx := 0
	for i, f := range order {
		if f == p.focus {
			idx = i
			break
		}
	}
	next := (idx + delta + len(order)) % len(order)
	p.focus = order[next]
}

func (p *ProfileBatchModal) editFocusedField(msg tea.KeyPressMsg) {
	switch p.focus {
	case ProfileBatchFocusClearIdentity:
		if isToggleKey(msg) {
			p.clearIdentity = !p.clearIdentity
			p.err = nil
		}
	case ProfileBatchFocusMode:
		if isToggleKey(msg) {
			p.isDetach = !p.isDetach
			p.optionCursor = 0
			p.err = nil
		}
	default:
		if isSpaceKey(msg) {
			p.toggleHighlightedOption()
			return
		}
		prevFilter := csvActiveFilterToken(p.profilesBuf.Text(), p.rawActiveOptions())
		if EditLineBuf(&p.profilesBuf, msg) {
			p.err = nil
			p.syncOptionCursorAfterEdit(prevFilter)
		}
	}
}

func (p *ProfileBatchModal) toggleHighlightedOption() {
	vis := p.VisibleOptions()
	if len(vis) == 0 {
		return
	}
	chosen := vis[ClampIndex(p.optionCursor, len(vis))].Value
	changed, exceeded := toggleCSVOption(&p.profilesBuf, chosen, p.rawActiveOptions(), inventory.MaxNodeProfiles)
	if exceeded {
		p.err = i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "profiles"))
		return
	}
	if changed {
		p.err = nil
		nextVis := p.VisibleOptions()
		if idx := indexOfOptionValue(nextVis, chosen); idx >= 0 {
			p.optionCursor = idx
		} else {
			p.optionCursor = ClampIndex(p.optionCursor, len(nextVis))
		}
	}
}

func (p *ProfileBatchModal) syncOptionCursorAfterEdit(prevFilter string) {
	nextFilter := csvActiveFilterToken(p.profilesBuf.Text(), p.rawActiveOptions())
	if nextFilter != prevFilter {
		p.optionCursor = 0
	}
	p.optionCursor = ClampIndex(p.optionCursor, len(p.VisibleOptions()))
}

func isToggleKey(msg tea.KeyPressMsg) bool {
	switch msg.String() {
	case "space", " ", "left", "right":
		return true
	default:
		return msg.Code == tea.KeySpace || msg.Text == " "
	}
}

func (p *ProfileBatchModal) ParseProfiles() ([]inventory.ProfileID, error) {
	raw := SplitCSV(p.profilesBuf.Text())
	if len(raw) == 0 {
		p.err = i18n.E(i18n.KeyTUIErrProfileBatchEmpty)
		return nil, p.err
	}
	out := make([]inventory.ProfileID, 0, len(raw))
	for _, s := range raw {
		pid, err := inventory.ParseProfileID(strings.TrimSpace(s))
		if err != nil {
			p.err = i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "profiles"))
			return nil, p.err
		}
		if !slices.ContainsFunc(out, pid.Equal) {
			out = append(out, pid)
		}
	}
	if len(out) > inventory.MaxNodeProfiles {
		p.err = i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "profiles"))
		return nil, p.err
	}
	p.submitting = true
	p.err = nil
	return out, nil
}
