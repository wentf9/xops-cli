package tuiview

import (
	"fmt"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func renderActiveModal(loc *i18n.Localizer, snap Snapshot) (string, bool) {
	switch {
	case snap.VaultModal != nil && snap.VaultModal.Active():
		return renderVaultUnlockModal(loc, snap), true
	case snap.NodeForm != nil && snap.NodeForm.Active():
		return renderNodeFormModal(loc, snap), true
	case snap.ConfirmModal != nil && snap.ConfirmModal.Active():
		return renderConfirmDeleteModal(loc, snap), true
	case snap.BatchTagModal != nil && snap.BatchTagModal.Active():
		return renderBatchTagModal(loc, snap), true
	case snap.LogSourceModal != nil && snap.LogSourceModal.Active():
		return renderLogSourceModal(loc, snap), true
	default:
		return "", false
	}
}

func renderVaultUnlockModal(loc *i18n.Localizer, snap Snapshot) string {
	vm := snap.VaultModal
	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(i18n.KeyTUIModalVaultTitle)))
	b.WriteByte('\n')
	if vm.UseKeyFile() {
		b.WriteString(snap.Theme.FieldActive.Render(loc.T(i18n.KeyTUIModalVaultModeKeyFile)))
	} else {
		b.WriteString(snap.Theme.FieldIdle.Render(loc.T(i18n.KeyTUIModalVaultModePass)))
		b.WriteByte('\n')
		// 仅使用星号掩码显示，绝不触碰任何明文口令字节。
		b.WriteString(snap.Theme.FieldActive.Render(loc.T(i18n.KeyTUIModalVaultPassLabel) + ": " + vm.MaskedDisplay()))
	}
	if vm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(vm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalVaultHint)))
	return snap.Theme.ModalBorder.Render(b.String())
}

func renderNodeFormModal(loc *i18n.Localizer, snap Snapshot) string {
	nf := snap.NodeForm
	var b strings.Builder
	title := loc.T(i18n.KeyTUIModalNodeNewTitle)
	if nf.IsEdit() {
		title = loc.T(i18n.KeyTUIModalNodeEditTitle, i18n.BoundStr("target", nf.Value(tuiform.NodeFieldID)))
	}
	b.WriteString(snap.Theme.ModalTitle.Render(title))
	for i := range tuiform.NodeFormFieldCount {
		field := tuiform.NodeFormField(i)
		label := loc.T(nodeFormFieldLabelKey(field))
		val := nf.Value(field)
		prefix := "  "
		style := snap.Theme.FieldIdle
		if nf.Focus() == field {
			prefix = "> "
			style = snap.Theme.FieldActive
		}
		b.WriteByte('\n')
		b.WriteString(style.Render(fmt.Sprintf("%s%-26s: %s", prefix, label, val)))
	}
	if syncLabel := nf.SyncSourceLabel(); syncLabel != "" {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.Muted.Render(fmt.Sprintf("  %-26s: %s",
			loc.T(i18n.KeyTUIModalNodeFieldSyncSource),
			SanitizeLogLine(syncLabel),
		)))
	}
	if fb := nf.ProbeFeedback(); fb.IsValid() {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.Success.Render(loc.Render(fb)))
	}
	if nf.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(nf.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalNodeOptionalIdentityHint)))
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalNodeHint)))
	return snap.Theme.ModalBorder.Render(b.String())
}

func nodeFormFieldLabelKey(f tuiform.NodeFormField) domi18n.MessageID {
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
		return i18n.KeyTUIModalNodeFieldCredential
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

func renderConfirmDeleteModal(loc *i18n.Localizer, snap Snapshot) string {
	cm := snap.ConfirmModal
	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(i18n.KeyTUIModalDeleteTitle)))
	b.WriteByte('\n')
	b.WriteString(snap.Theme.BannerWrn.Render(loc.T(i18n.KeyTUIModalDeleteBody, i18n.BoundStr("target", cm.NodeID()))))
	if cm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(cm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalDeleteHint)))
	return snap.Theme.ModalBorder.Render(b.String())
}

func renderBatchTagModal(loc *i18n.Localizer, snap Snapshot) string {
	bm := snap.BatchTagModal
	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(
		i18n.KeyTUIModalBatchTagTitle,
		i18n.Int("count", len(bm.NodeIDs())),
	)))
	addStyle, remStyle := snap.Theme.FieldIdle, snap.Theme.FieldIdle
	addPre, remPre := "  ", "  "
	if bm.Focus() == 0 {
		addStyle = snap.Theme.FieldActive
		addPre = "> "
	} else {
		remStyle = snap.Theme.FieldActive
		remPre = "> "
	}
	b.WriteByte('\n')
	b.WriteString(addStyle.Render(fmt.Sprintf("%s%s: %s", addPre, loc.T(i18n.KeyTUIModalBatchTagAdd), bm.AddText())))
	b.WriteByte('\n')
	b.WriteString(remStyle.Render(fmt.Sprintf("%s%s: %s", remPre, loc.T(i18n.KeyTUIModalBatchTagRemove), bm.RemoveText())))
	if bm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(bm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalBatchTagHint)))
	return snap.Theme.ModalBorder.Render(b.String())
}

func renderLogSourceModal(loc *i18n.Localizer, snap Snapshot) string {
	lm := snap.LogSourceModal
	var b strings.Builder
	b.WriteString(snap.Theme.ModalTitle.Render(loc.T(
		i18n.KeyTUIModalLogsTitle,
		i18n.BoundStr("target", PickStr(lm.Target(), "-")),
	)))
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
		b.WriteString(snap.Theme.FieldActive.Render(fmt.Sprintf("> %s: %s", loc.T(i18n.KeyTUIModalLogsPathLabel), lm.PathInput())))
	} else {
		renderDockerPickerBody(loc, snap, lm, &b)
	}
	if lm.Err() != nil {
		b.WriteByte('\n')
		b.WriteString(snap.Theme.FieldErr.Render(loc.RenderError(lm.Err())))
	}
	b.WriteByte('\n')
	b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIModalLogsHint)))
	return snap.Theme.ModalBorder.Render(b.String())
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
