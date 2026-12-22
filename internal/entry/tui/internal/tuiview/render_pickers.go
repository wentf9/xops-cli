package tuiview

import (
	"fmt"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func modalInnerMaxCols(snap Snapshot, frame modalFrame) int {
	if snap.Width <= 0 {
		return 0
	}
	return frame.availInputCols(snap.Width, 0)
}

func renderBatchTagOptionsPanel(
	loc *i18n.Localizer,
	snap Snapshot,
	bm *tuiform.BatchTagModal,
	frame modalFrame,
	b *strings.Builder,
) {
	allOpts := bm.AllActiveOptions()
	visOpts := bm.VisibleOptions()
	headerKey, emptyKey := i18n.KeyTUIModalBatchTagOptionsAdd, i18n.KeyTUIModalBatchTagOptionsEmpty
	if bm.Focus() == tuiform.BatchTagFocusRemove {
		headerKey, emptyKey = i18n.KeyTUIModalBatchTagOptionsRem, i18n.KeyTUIModalBatchTagRemoveEmpty
	}
	maxCols := modalInnerMaxCols(snap, frame)
	maxRows := min(max(snap.Height-14, 4), 8)
	renderInlineOptionChecklist(loc, snap, b, inlineChecklistSpec{
		headerKey:      headerKey,
		emptyKey:       emptyKey,
		singleBadgeKey: i18n.KeyTUIModalOptionOnTarget,
		allCount:       len(allOpts),
		visible:        visOpts,
		cursor:         bm.OptionCursor(),
		cursorActive:   true,
		isSelected:     bm.IsOptionSelected,
		maxRows:        maxRows,
		maxCols:        maxCols,
	})
}

func renderProfileBatchOptionsPanel(
	loc *i18n.Localizer,
	snap Snapshot,
	pm *tuiform.ProfileBatchModal,
	frame modalFrame,
	b *strings.Builder,
) {
	allOpts := pm.AllActiveOptions()
	visOpts := pm.VisibleOptions()
	headerKey, emptyKey := i18n.KeyTUIModalProfileBatchOptsAttach, i18n.KeyTUIModalProfileBatchOptsEmpty
	if pm.IsDetach() {
		headerKey, emptyKey = i18n.KeyTUIModalProfileBatchOptsDetach, i18n.KeyTUIModalProfileBatchDetachEmpty
	}
	maxCols := modalInnerMaxCols(snap, frame)
	maxRows := min(max(snap.Height-15, 4), 8)
	renderInlineOptionChecklist(loc, snap, b, inlineChecklistSpec{
		headerKey:      headerKey,
		emptyKey:       emptyKey,
		singleBadgeKey: i18n.KeyTUIModalOptionAttached,
		allCount:       len(allOpts),
		visible:        visOpts,
		cursor:         pm.OptionCursor(),
		cursorActive:   pm.Focus() == tuiform.ProfileBatchFocusProfiles,
		isSelected:     pm.IsOptionSelected,
		maxRows:        maxRows,
		maxCols:        maxCols,
	})
}

type inlineChecklistSpec struct {
	headerKey      domi18n.MessageID
	emptyKey       domi18n.MessageID
	singleBadgeKey domi18n.MessageID
	allCount       int
	visible        []tuiform.OptionChoice
	cursor         int
	cursorActive   bool
	isSelected     func(string) bool
	maxRows        int
	maxCols        int
}

func renderInlineOptionChecklist(
	loc *i18n.Localizer,
	snap Snapshot,
	b *strings.Builder,
	spec inlineChecklistSpec,
) {
	b.WriteByte('\n')
	if spec.allCount == 0 {
		line := "  " + loc.T(spec.emptyKey)
		b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(line, spec.maxCols)))
		return
	}
	header := "  " + loc.T(spec.headerKey, i18n.Int("shown", len(spec.visible)), i18n.Int("total", spec.allCount))
	b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(header, spec.maxCols)))
	if len(spec.visible) == 0 {
		b.WriteByte('\n')
		noMatch := "    " + loc.T(i18n.KeyTUIModalOptionNoMatch)
		b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(noMatch, spec.maxCols)))
		return
	}
	start, end := tuiform.VisibleWindow(spec.cursor, len(spec.visible), spec.maxRows)
	valW := computeOptionValueWidth(spec.visible[start:end])
	for i := start; i < end; i++ {
		b.WriteByte('\n')
		opt := spec.visible[i]
		isCur := spec.cursorActive && i == spec.cursor
		selected := spec.isSelected(opt.Value)
		b.WriteString(renderOptionRow(loc, snap, opt, optionRowStyle{
			indent:         "  ",
			multi:          true,
			isCursor:       isCur,
			isSelected:     selected,
			valWidth:       valW,
			maxCols:        spec.maxCols,
			singleBadgeKey: spec.singleBadgeKey,
		}))
	}
}

func renderNodeFormAvailPreview(
	loc *i18n.Localizer,
	snap Snapshot,
	nf *tuiform.NodeForm,
	frame modalFrame,
	b *strings.Builder,
) {
	opts := nf.FocusedFieldOptions()
	if len(opts) == 0 {
		return
	}
	multi := nf.FocusedFieldPickerMulti()
	preview := formatOptionPreviewChips(opts, multi, nf.FocusedFieldOptionSelected, 6)
	key := i18n.KeyTUIModalNodeAvailSpace
	if nf.FocusedFieldPickerUsesCtrlOOnly() {
		key = i18n.KeyTUIModalNodeAvailCtrlO
	}
	line := "  " + loc.T(key, i18n.BoundStr("items", preview))
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(line, modalInnerMaxCols(snap, frame))))
}

func formatOptionPreviewChips(
	opts []tuiform.OptionChoice,
	multi bool,
	isSelected func(string) bool,
	maxShow int,
) string {
	limit := min(len(opts), maxShow)
	parts := make([]string, 0, limit)
	for i := range limit {
		val := SanitizeLogLine(opts[i].Value)
		if isSelected(opts[i].Value) {
			if multi {
				parts = append(parts, "[x] "+val)
			} else {
				parts = append(parts, "(*) "+val)
			}
			continue
		}
		if multi {
			parts = append(parts, "[ ] "+val)
		} else {
			parts = append(parts, val)
		}
	}
	joined := strings.Join(parts, "  ")
	if len(opts) > limit {
		joined += fmt.Sprintf(" (+%d)", len(opts)-limit)
	}
	return joined
}

func renderNodeFormPickerModal(
	loc *i18n.Localizer,
	snap Snapshot,
	nf *tuiform.NodeForm,
	frame modalFrame,
) (string, cursorHint) {
	pk := nf.Picker()
	filtered := pk.FilteredOptions()
	maxCols := modalInnerMaxCols(snap, frame)
	fieldLabel := loc.T(nodeFormFieldLabelKey(nf.Focus(), nf.AuthMode()))

	var title string
	switch {
	case pk.IsMulti() && pk.MaxItems() > 0:
		title = loc.T(
			i18n.KeyTUIModalPickerTitleCap,
			i18n.Str("field", fieldLabel),
			i18n.Int("selected", pk.SelectedCount()),
			i18n.Int("max", pk.MaxItems()),
			i18n.Int("shown", len(filtered)),
			i18n.Int("total", pk.TotalOptions()),
		)
	case pk.IsMulti():
		title = loc.T(
			i18n.KeyTUIModalPickerTitleCount,
			i18n.Str("field", fieldLabel),
			i18n.Int("selected", pk.SelectedCount()),
			i18n.Int("shown", len(filtered)),
			i18n.Int("total", pk.TotalOptions()),
		)
	default:
		title = loc.T(
			i18n.KeyTUIModalPickerTitle,
			i18n.Str("field", fieldLabel),
			i18n.Int("shown", len(filtered)),
			i18n.Int("total", pk.TotalOptions()),
		)
	}

	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(TruncateColsEllipsis(title, maxCols)))
	b.WriteByte('\n')
	filterRow, hint := renderModalInputRow(
		snap,
		loc.T(i18n.KeyTUIModalPickerFilter),
		true,
		pk.FilterText(),
		pk.FilterViewport,
		frame,
		strings.Count(b.String(), "\n"),
	)
	b.WriteString(filterRow)

	if len(filtered) == 0 {
		b.WriteByte('\n')
		noMatch := "  " + loc.T(i18n.KeyTUIModalOptionNoMatch)
		b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(noMatch, maxCols)))
	} else {
		cur := pk.Cursor()
		maxRows := min(max(snap.Height-12, 5), 10)
		start, end := tuiform.VisibleWindow(cur, len(filtered), maxRows)
		valW := computeOptionValueWidth(filtered[start:end])
		for i := start; i < end; i++ {
			b.WriteByte('\n')
			opt := filtered[i]
			b.WriteString(renderOptionRow(loc, snap, opt, optionRowStyle{
				indent:     "  ",
				multi:      pk.IsMulti(),
				isCursor:   i == cur,
				isSelected: pk.IsSelected(opt.Value),
				valWidth:   valW,
				maxCols:    maxCols,
			}))
		}
	}

	if pk.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(TruncateColsEllipsis(loc.RenderError(pk.Err()), maxCols)))
	}
	b.WriteByte('\n')
	hintKey := i18n.KeyTUIModalPickerHintSingle
	if pk.IsMulti() {
		hintKey = i18n.KeyTUIModalPickerHintMulti
	} else if pk.AllowSpace() {
		hintKey = i18n.KeyTUIModalPickerHintSingleNoSpace
	}
	renderWrappedModalLines(&b, loc.T(hintKey), maxCols, snap.Theme.Muted)
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

type optionRowStyle struct {
	indent         string
	multi          bool
	isCursor       bool
	isSelected     bool
	valWidth       int
	maxCols        int
	singleBadgeKey domi18n.MessageID
}

func renderOptionRow(loc *i18n.Localizer, snap Snapshot, opt tuiform.OptionChoice, st optionRowStyle) string {
	prefix := "  "
	if st.isCursor {
		prefix = "> "
	}
	mark := formatOptionMark(st.multi, st.isSelected)
	val := SanitizeLogLine(opt.Value)
	detail := formatOptionDetail(loc, opt, st.singleBadgeKey)
	var line string
	if detail != "" {
		line = fmt.Sprintf("%s%s%s %s  %s", st.indent, prefix, mark, termkit.PadRightCols(val, st.valWidth), detail)
	} else {
		line = fmt.Sprintf("%s%s%s %s", st.indent, prefix, mark, val)
	}
	line = TruncateColsEllipsis(line, st.maxCols)
	switch {
	case st.isCursor:
		return snap.Theme.Selected.Render(line)
	case st.isSelected:
		return snap.Theme.MultiSelected.Render(line)
	default:
		return snap.Theme.FieldIdle.Render(line)
	}
}

func formatOptionMark(multi, selected bool) string {
	if multi {
		if selected {
			return "[x]"
		}
		return "[ ]"
	}
	if selected {
		return "(*)"
	}
	return "( )"
}

func formatOptionDetail(loc *i18n.Localizer, opt tuiform.OptionChoice, singleBadgeKey domi18n.MessageID) string {
	var parts []string
	if opt.TargetTotal > 1 && opt.MatchCount > 0 {
		parts = append(parts, fmt.Sprintf("(%d/%d)", opt.MatchCount, opt.TargetTotal))
	} else if opt.TargetTotal == 1 && opt.MatchCount == 1 && singleBadgeKey.IsValid() {
		parts = append(parts, "("+loc.T(singleBadgeKey)+")")
	}
	if opt.User != "" {
		parts = append(parts, "user="+SanitizeLogLine(opt.User))
	}
	if opt.ProxyLabel != "" {
		parts = append(parts, SanitizeLogLine(opt.ProxyLabel))
	}
	if opt.PrivilegeLabel != "" {
		parts = append(parts, SanitizeLogLine(opt.PrivilegeLabel))
	}
	if len(opt.Tags) > 0 {
		parts = append(parts, "["+SanitizeLogLine(strings.Join(opt.Tags, ","))+"]")
	}
	if opt.Description != "" {
		parts = append(parts, SanitizeLogLine(opt.Description))
	}
	return strings.Join(parts, " ")
}

func computeOptionValueWidth(opts []tuiform.OptionChoice) int {
	w := 8
	for _, opt := range opts {
		w = max(w, min(termkit.StringWidth(SanitizeLogLine(opt.Value)), 22))
	}
	return w
}
