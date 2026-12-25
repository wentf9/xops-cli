package tuiview

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const nodeFormLabelCols = 26

type modalFrame struct {
	startRow int
	top      int
	left     int
	right    int
}

func computeModalFrame(style lipgloss.Style, startRow int) modalFrame {
	return modalFrame{
		startRow: startRow,
		top:      style.GetMarginTop() + style.GetBorderTopSize() + style.GetPaddingTop(),
		left:     style.GetMarginLeft() + style.GetBorderLeftSize() + style.GetPaddingLeft(),
		right:    style.GetMarginRight() + style.GetBorderRightSize() + style.GetPaddingRight(),
	}
}

func (f modalFrame) availInputCols(totalWidth, prefixCols int) int {
	if totalWidth <= 0 {
		return 0
	}
	return max(totalWidth-f.left-f.right-prefixCols, 1)
}

func (f modalFrame) cursorAt(prefixCols, cursorCol, innerY int) cursorHint {
	return cursorHint{
		x:     f.left + prefixCols + cursorCol,
		y:     f.startRow + f.top + innerY,
		valid: true,
	}
}

func renderActiveModal(loc *i18n.Localizer, snap Snapshot, startRow int) (string, cursorHint, bool) {
	frame := computeModalFrame(snap.Theme.ModalBorder, startRow)
	switch {
	case snap.VaultModal != nil && snap.VaultModal.Active():
		text, cur := renderVaultUnlockModal(loc, snap, frame)
		return text, cur, true
	case snap.NodeForm != nil && snap.NodeForm.Active():
		text, cur := renderNodeFormModal(loc, snap, frame)
		return text, cur, true
	case snap.ConfirmModal != nil && snap.ConfirmModal.Active():
		return renderConfirmDeleteModal(loc, snap), cursorHint{}, true
	case snap.BatchTagModal != nil && snap.BatchTagModal.Active():
		text, cur := renderBatchTagModal(loc, snap, frame)
		return text, cur, true
	case snap.ProfileBatchModal != nil && snap.ProfileBatchModal.Active():
		text, cur := renderProfileBatchModal(loc, snap, frame)
		return text, cur, true
	case snap.LogSourceModal != nil && snap.LogSourceModal.Active():
		text, cur := renderLogSourceModal(loc, snap, frame)
		return text, cur, true
	default:
		return "", cursorHint{}, false
	}
}

func renderVaultUnlockModal(loc *i18n.Localizer, snap Snapshot, frame modalFrame) (string, cursorHint) {
	vm := snap.VaultModal
	var b strings.Builder
	var hint cursorHint
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(i18n.KeyTUIModalVaultTitle)))
	b.WriteByte('\n')
	if vm.UseKeyFile() {
		b.WriteString(snap.Theme.FieldActive.Render(loc.T(i18n.KeyTUIModalVaultModeKeyFile)))
	} else {
		b.WriteString(snap.Theme.FieldIdle.Render(loc.T(i18n.KeyTUIModalVaultModePass)))
		b.WriteByte('\n')
		passPrefix := loc.T(i18n.KeyTUIModalVaultPassLabel) + ": "
		prefixCols := termkit.StringWidth(passPrefix)
		visibleMask, cursorCol := vm.Viewport(frame.availInputCols(snap.Width, prefixCols))
		hint = frame.cursorAt(prefixCols, cursorCol, strings.Count(b.String(), "\n"))
		b.WriteString(snap.Theme.FieldActive.Render(passPrefix + visibleMask))
	}
	if vm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(vm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalVaultHint)))
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

func renderNodeFormModal(loc *i18n.Localizer, snap Snapshot, frame modalFrame) (string, cursorHint) {
	nf := snap.NodeForm
	if nf.PickerActive() {
		return renderNodeFormPickerModal(loc, snap, nf, frame)
	}
	var b strings.Builder
	var hint cursorHint
	title := loc.T(i18n.KeyTUIModalNodeNewTitle)
	switch {
	case nf.IsEdit():
		title = loc.T(i18n.KeyTUIModalNodeEditTitle, i18n.BoundStr("target", nf.Value(tuiform.NodeFieldID)))
	case nf.IsBindHost():
		title = loc.T(i18n.KeyTUIModalNodeBindTitle, i18n.BoundStr("target", PickStr(nf.OrigHostID(), nf.Value(tuiform.NodeFieldID))))
	}
	b.WriteString(snap.Theme.ModalTitle.Render(title))
	for i := range tuiform.NodeFormFieldCount {
		b.WriteByte('\n')
		innerY := strings.Count(b.String(), "\n")
		rowText, rowCursor := renderNodeFormRow(loc, snap, nf, tuiform.NodeFormField(i), frame, innerY)
		b.WriteString(rowText)
		if rowCursor.valid {
			hint = rowCursor
		}
	}
	if syncLabel := nf.SyncSourceLabel(); syncLabel != "" {
		b.WriteByte('\n')
		syncPrefix := "  " + termkit.PadRightCols(loc.T(i18n.KeyTUIModalNodeFieldSyncSource), nodeFormLabelCols) + ": "
		b.WriteString(snap.Theme.Muted.Render(syncPrefix + SanitizeLogLine(syncLabel)))
	}
	if hostAliases := formatSanitizedCSV(nf.HostAliases()); hostAliases != "" {
		b.WriteByte('\n')
		aliasPrefix := "  " + termkit.PadRightCols(loc.T(i18n.KeyTUIModalNodeFieldHostAliases), nodeFormLabelCols) + ": "
		b.WriteString(snap.Theme.Muted.Render(TruncateColsEllipsis(aliasPrefix+hostAliases, modalInnerMaxCols(snap, frame))))
	}
	renderNodeFormAvailPreview(loc, snap, nf, frame, &b)
	if fb := nf.ProbeFeedback(); fb.IsValid() {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.Success.Render(loc.Render(fb)))
	}
	if nf.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(nf.Err())))
	}
	b.WriteByte('\n')
	renderWrappedModalLines(&b, loc.T(i18n.KeyTUIModalNodeOptionalIdentityHint), modalInnerMaxCols(snap, frame), snap.Theme.Muted)
	b.WriteByte('\n')
	renderWrappedModalLines(&b, loc.T(i18n.KeyTUIModalNodeHint), modalInnerMaxCols(snap, frame), snap.Theme.Muted)
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

func renderNodeFormRow(
	loc *i18n.Localizer,
	snap Snapshot,
	nf *tuiform.NodeForm,
	field tuiform.NodeFormField,
	frame modalFrame,
	innerY int,
) (string, cursorHint) {
	label := loc.T(nodeFormFieldLabelKey(field, nf.AuthMode()))
	prefix := "  "
	style := snap.Theme.FieldIdle
	focused := nf.Focus() == field
	if focused {
		prefix = "> "
		style = snap.Theme.FieldActive
	}
	fieldPrefix := prefix + termkit.PadRightCols(label, nodeFormLabelCols) + ": "
	if nf.FieldReadOnly(field) {
		hintKey := i18n.KeyTUIModalNodeCredNotNeeded
		if nf.AuthMode() == tuiform.AuthModePasswordPrompt {
			hintKey = i18n.KeyTUIModalNodeCredPrompt
		}
		roStyle := snap.Theme.Muted
		if focused {
			roStyle = style
		}
		return roStyle.Render(fieldPrefix + loc.T(hintKey)), cursorHint{}
	}
	prefixCols := termkit.StringWidth(fieldPrefix)
	if focused && !field.IsEnumField() {
		val, cursorCol := nf.FieldViewport(field, frame.availInputCols(snap.Width, prefixCols))
		return style.Render(fieldPrefix + val), frame.cursorAt(prefixCols, cursorCol, innerY)
	}
	return style.Render(fieldPrefix + TruncateColsEllipsis(nf.Value(field), frame.availInputCols(snap.Width, prefixCols))), cursorHint{}
}

func nodeFormFieldLabelKey(f tuiform.NodeFormField, authMode string) domi18n.MessageID {
	switch f {
	case tuiform.NodeFieldID:
		return i18n.KeyTUIModalNodeFieldID
	case tuiform.NodeFieldEndpoint:
		return i18n.KeyTUIModalNodeFieldEndpoint
	case tuiform.NodeFieldUser:
		return i18n.KeyTUIModalNodeFieldUser
	case tuiform.NodeFieldAuthMode:
		return i18n.KeyTUIModalNodeFieldAuth
	case tuiform.NodeFieldCredential:
		return nodeFormCredentialLabelKey(authMode)
	case tuiform.NodeFieldAliases:
		return i18n.KeyTUIModalNodeFieldAliases
	case tuiform.NodeFieldTags:
		return i18n.KeyTUIModalNodeFieldTags
	case tuiform.NodeFieldGroup:
		return i18n.KeyTUIModalNodeFieldGroup
	case tuiform.NodeFieldPrivilege:
		return i18n.KeyTUIModalNodeFieldPrivilege
	case tuiform.NodeFieldProfiles:
		return i18n.KeyTUIModalNodeFieldProfiles
	default:
		return i18n.KeyTUIModalNodeFieldDesc
	}
}

func nodeFormCredentialLabelKey(authMode string) domi18n.MessageID {
	switch authMode {
	case tuiform.AuthModePrivateKey:
		return i18n.KeyTUIModalNodeFieldCredKey
	case tuiform.AuthModePassword:
		return i18n.KeyTUIModalNodeFieldCredPass
	case tuiform.AuthModePasswordRef:
		return i18n.KeyTUIModalNodeFieldCredRef
	default:
		return i18n.KeyTUIModalNodeFieldCredNone
	}
}

const maxModalTargetPreview = 5

func modalBodyWrapCols(totalWidth int) int {
	if totalWidth <= 0 {
		return 0
	}
	return max(totalWidth-8, 36)
}

func renderWrappedModalLines(b *strings.Builder, text string, maxCols int, style lipgloss.Style) {
	lines := WrapTextCols(text, maxCols)
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(style.Render(line))
	}
}

func renderBatchTargetsLine(b *strings.Builder, loc *i18n.Localizer, snap Snapshot, ids []string) {
	if len(ids) == 0 {
		return
	}
	preview := SanitizeLogLine(tuiform.FormatTargetPreview(ids, maxModalTargetPreview))
	text := loc.T(i18n.KeyTUIModalBatchTargets, i18n.BoundStr("targets", preview))
	b.WriteByte('\n')
	renderWrappedModalLines(b, text, modalBodyWrapCols(snap.Width), snap.Theme.Muted)
}

func renderConfirmDeleteModal(loc *i18n.Localizer, snap Snapshot) string {
	cm := snap.ConfirmModal
	var title, body string
	switch {
	case cm.IsBatch():
		ids := cm.NodeIDs()
		title = loc.T(i18n.KeyTUIModalBatchDeleteTitle, i18n.Int("count", len(ids)))
		body = loc.T(
			i18n.KeyTUIModalBatchDeleteBody,
			i18n.Int("count", len(ids)),
			i18n.BoundStr("targets", SanitizeLogLine(tuiform.FormatTargetPreview(ids, maxModalTargetPreview))),
		)
	case cm.IsHost():
		title = loc.T(i18n.KeyTUIModalDeleteHostTitle)
		body = loc.T(i18n.KeyTUIModalDeleteHostBody, i18n.BoundStr("target", formatTargetWithAliasBudget(snap, cm.NodeID(), targetLookupStandaloneHost, targetAliasMaxCols)))
	default:
		title = loc.T(i18n.KeyTUIModalDeleteTitle)
		body = loc.T(i18n.KeyTUIModalDeleteBody, i18n.BoundStr("target", formatTargetWithAliasBudget(snap, cm.NodeID(), targetLookupManagedNode, targetAliasMaxCols)))
	}
	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(title))
	b.WriteByte('\n')
	renderWrappedModalLines(&b, body, modalBodyWrapCols(snap.Width), snap.Theme.BannerWrn)
	if cm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(cm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalDeleteHint)))
	return snap.Theme.ModalBorder.Render(b.String())
}

func renderBatchTagModal(loc *i18n.Localizer, snap Snapshot, frame modalFrame) (string, cursorHint) {
	bm := snap.BatchTagModal
	var b strings.Builder
	var hint cursorHint
	ids := bm.NodeIDs()
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(
		i18n.KeyTUIModalBatchTagTitle,
		i18n.Int("count", len(ids)),
	)))
	b.WriteByte('\n')
	addRow, addCur := renderModalInputRow(snap, loc.T(i18n.KeyTUIModalBatchTagAdd), bm.Focus() == tuiform.BatchTagFocusAdd, bm.AddText(), bm.AddViewport, frame, strings.Count(b.String(), "\n"))
	b.WriteString(addRow)
	if addCur.valid {
		hint = addCur
	}
	b.WriteByte('\n')
	remRow, remCur := renderModalInputRow(
		snap,
		loc.T(i18n.KeyTUIModalBatchTagRemove),
		bm.Focus() == tuiform.BatchTagFocusRemove,
		bm.RemoveText(),
		bm.RemoveViewport,
		frame,
		strings.Count(b.String(), "\n"),
	)
	b.WriteString(remRow)
	if remCur.valid {
		hint = remCur
	}
	renderBatchTagOptionsPanel(loc, snap, bm, frame, &b)
	renderBatchTargetsLine(&b, loc, snap, ids)
	if bm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(bm.Err())))
	}
	b.WriteByte('\n')
	renderWrappedModalLines(&b, loc.T(i18n.KeyTUIModalBatchTagHint), modalInnerMaxCols(snap, frame), snap.Theme.Muted)
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

func renderProfileBatchModal(loc *i18n.Localizer, snap Snapshot, frame modalFrame) (string, cursorHint) {
	pm := snap.ProfileBatchModal
	var b strings.Builder
	var hint cursorHint
	ids := pm.NodeIDs()
	titleKey := i18n.KeyTUIModalProfileBatchTitle
	if pm.IsDetach() {
		titleKey = i18n.KeyTUIModalProfileBatchDetach
	}
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(titleKey, i18n.Int("count", len(ids)))))
	b.WriteByte('\n')
	profRow, profCur := renderModalInputRow(
		snap,
		loc.T(i18n.KeyTUIModalProfileBatchProfiles),
		pm.Focus() == tuiform.ProfileBatchFocusProfiles,
		pm.ProfilesText(),
		pm.ProfilesViewport,
		frame,
		strings.Count(b.String(), "\n"),
	)
	b.WriteString(profRow)
	if profCur.valid {
		hint = profCur
	}
	b.WriteByte('\n')
	b.WriteString(renderProfileBatchClearIdentityRow(loc, snap, pm))
	b.WriteByte('\n')
	b.WriteString(renderProfileBatchModeRow(loc, snap, pm))
	renderProfileBatchOptionsPanel(loc, snap, pm, frame, &b)
	renderBatchTargetsLine(&b, loc, snap, ids)
	if pm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(pm.Err())))
	}
	b.WriteByte('\n')
	renderWrappedModalLines(&b, loc.T(i18n.KeyTUIModalProfileBatchHint), modalInnerMaxCols(snap, frame), snap.Theme.Muted)
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

func renderProfileBatchClearIdentityRow(loc *i18n.Localizer, snap Snapshot, pm *tuiform.ProfileBatchModal) string {
	if pm.IsDetach() {
		return snap.Theme.Muted.Render("  [ ] " + loc.T(i18n.KeyTUIModalProfileBatchClearIdent) + " " + loc.T(i18n.KeyTUIModalProfileBatchClearNA))
	}
	check := "[ ]"
	if pm.ClearIdentity() {
		check = "[x]"
	}
	prefix := "  "
	style := snap.Theme.FieldIdle
	if pm.Focus() == tuiform.ProfileBatchFocusClearIdentity {
		prefix = "> "
		style = snap.Theme.FieldActive
	}
	return style.Render(prefix + check + " " + loc.T(i18n.KeyTUIModalProfileBatchClearIdent))
}

func renderProfileBatchModeRow(loc *i18n.Localizer, snap Snapshot, pm *tuiform.ProfileBatchModal) string {
	prefix := "  "
	style := snap.Theme.FieldIdle
	if pm.Focus() == tuiform.ProfileBatchFocusMode {
		prefix = "> "
		style = snap.Theme.FieldActive
	}
	attachLbl := loc.T(i18n.KeyTUIModalProfileBatchModeAttach)
	detachLbl := loc.T(i18n.KeyTUIModalProfileBatchModeDetach)
	modeVal := "[" + attachLbl + "] / " + detachLbl
	if pm.IsDetach() {
		modeVal = attachLbl + " / [" + detachLbl + "]"
	}
	return style.Render(prefix + loc.T(i18n.KeyTUIModalProfileBatchMode) + ": " + modeVal)
}

func renderLogSourceModal(loc *i18n.Localizer, snap Snapshot, frame modalFrame) (string, cursorHint) {
	lm := snap.LogSourceModal
	var b strings.Builder
	var hint cursorHint
	maxCols := modalInnerMaxCols(snap, frame)
	baseTitle := loc.T(
		i18n.KeyTUIModalLogsTitle,
		i18n.BoundStr("target", PickStr(SanitizeLogLine(lm.Target()), "-")),
	)
	aliasBudget := resolveTargetAliasBudget(maxCols, termkit.StringWidth(baseTitle))
	title := loc.T(
		i18n.KeyTUIModalLogsTitle,
		i18n.BoundStr("target", PickStr(formatTargetWithAliasBudget(snap, lm.Target(), targetLookupAny, aliasBudget), "-")),
	)
	b.WriteString(snap.Theme.ModalTitle.Render(TruncateColsEllipsis(title, maxCols)))
	b.WriteByte('\n')
	fileTab := snap.Theme.TabIdle.Render(loc.T(i18n.KeyTUIModalLogsTabFile))
	dockerTab := snap.Theme.TabIdle.Render(loc.T(i18n.KeyTUIModalLogsTabDocker))
	if lm.Mode() == tuiform.LogSourceManualPath {
		fileTab = snap.Theme.TabActive.Render(loc.T(i18n.KeyTUIModalLogsTabFile))
	} else {
		dockerTab = snap.Theme.TabActive.Render(loc.T(i18n.KeyTUIModalLogsTabDocker))
	}
	b.WriteString(fileTab + " " + dockerTab)
	b.WriteByte('\n')
	if lm.Mode() == tuiform.LogSourceManualPath {
		row, rowCur := renderModalInputRow(snap, loc.T(i18n.KeyTUIModalLogsPathLabel), true, lm.PathInput(), lm.Viewport, frame, strings.Count(b.String(), "\n"))
		b.WriteString(row)
		hint = rowCur
	} else {
		renderDockerPickerBody(loc, snap, lm, &b)
	}
	if lm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(lm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalLogsHint)))
	return snap.Theme.ModalBorder.Render(b.String()), hint
}

func renderModalInputRow(
	snap Snapshot,
	label string,
	focused bool,
	fullText string,
	viewport func(int) (string, int),
	frame modalFrame,
	innerY int,
) (string, cursorHint) {
	prefix := "  "
	style := snap.Theme.FieldIdle
	if focused {
		prefix = "> "
		style = snap.Theme.FieldActive
	}
	fieldPrefix := prefix + label + ": "
	prefixCols := termkit.StringWidth(fieldPrefix)
	if !focused {
		return style.Render(fieldPrefix + TruncateColsEllipsis(fullText, frame.availInputCols(snap.Width, prefixCols))), cursorHint{}
	}
	val, cursorCol := viewport(frame.availInputCols(snap.Width, prefixCols))
	return style.Render(fieldPrefix + val), frame.cursorAt(prefixCols, cursorCol, innerY)
}

func renderDockerPickerBody(loc *i18n.Localizer, snap Snapshot, lm *tuiform.LogSourceModal, b *strings.Builder) {
	if lm.DockerLoading() {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalLogsDockerLoading)))
		return
	}
	containers := lm.Containers()
	if len(containers) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalLogsDockerEmpty)))
		return
	}
	maxRows := max(snap.Height-14, 5)
	start, end := tuiform.VisibleWindow(lm.SelectedIdx(), len(containers), maxRows)
	for i := start; i < end; i++ {
		c := containers[i]
		prefix := "  "
		if i == lm.SelectedIdx() {
			prefix = "> "
		}
		line := fmt.Sprintf("%s%-20s %-12s %-24s %s", prefix, c.Name, ShortID(c.ID), c.Image, c.Status)
		if i == lm.SelectedIdx() {
			b.WriteString(snap.Theme.Selected.Render(line))
		} else {
			b.WriteString(line)
		}
		if i+1 < end {
			b.WriteByte('\n')
		}
	}
}
