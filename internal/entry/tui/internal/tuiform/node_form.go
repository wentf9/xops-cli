package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

const (
	AuthModeAgent          = "agent"
	AuthModePrivateKey     = "private_key"
	AuthModePassword       = "password"
	AuthModePasswordRef    = "password_ref"
	AuthModePasswordPrompt = "password_prompt"

	NodeFormFieldCount = 11
	maxFormFieldRunes  = 256
)

type NodeFormField int

const (
	NodeFieldID NodeFormField = iota
	NodeFieldEndpoint
	NodeFieldUser
	NodeFieldAuthMode
	NodeFieldCredential
	NodeFieldAliases
	NodeFieldTags
	NodeFieldGroup
	NodeFieldPrivilege
	NodeFieldProfiles
	NodeFieldDescription
)

func (f NodeFormField) IsEnumField() bool {
	return f == NodeFieldAuthMode || f == NodeFieldPrivilege
}

type NodeForm struct {
	seq                 uint64
	active              bool
	isEdit              bool
	bindExistingHost    bool
	origNodeID          string
	origHostID          string
	origIdentID         string
	origNodeSyncSource  algebraic.Option[inventory.SyncSource]
	origHostSyncSource  algebraic.Option[inventory.SyncSource]
	origIdentSyncSource algebraic.Option[inventory.SyncSource]
	origHostAliases     []string
	origHostTags        []string
	syncSourceLabel     string
	idManuallyEdited    bool
	origValues          [NodeFormFieldCount]string
	focus               NodeFormField
	fields              [NodeFormFieldCount]termkit.LineBuf
	authIdx             int
	privIdx             int
	secretBuf           maskedByteBuf
	options             InventoryOptions
	picker              OptionPicker
	submitting          bool
	probing             bool
	probeFeedback       domi18n.Message
	err                 error
}

func authModeOptions() []string {
	return []string{AuthModeAgent, AuthModePrivateKey, AuthModePassword, AuthModePasswordRef, AuthModePasswordPrompt}
}

func privilegeOptions() []string {
	return []string{"none", "sudo", "sudo-nopass", "doas", "doas-nopass", "su", "auto"}
}

func newNodeFormFields() [NodeFormFieldCount]termkit.LineBuf {
	var fields [NodeFormFieldCount]termkit.LineBuf
	for i := range fields {
		fields[i] = termkit.NewLineBuf(maxFormFieldRunes)
	}
	return fields
}

func (f *NodeForm) OpenCreate() {
	f.secretBuf.close()
	nextSeq := f.seq + 1
	*f = NodeForm{
		seq:    nextSeq,
		active: true,
		focus:  NodeFieldID,
		fields: newNodeFormFields(),
	}
	f.fields[NodeFieldAuthMode].SetText(authModeOptions()[0])
	f.fields[NodeFieldPrivilege].SetText(privilegeOptions()[0])
}

func (f *NodeForm) OpenBindHost(item HostItem) {
	f.secretBuf.close()
	hostID := strings.TrimSpace(item.HostID)
	if hostID == "" {
		hostID = strings.TrimSpace(item.NodeID)
	}
	syncLabel := item.SyncSourceLabel
	if syncLabel == "" {
		syncLabel = FormatSyncSource(item.HostSyncSource)
	}
	nextSeq := f.seq + 1
	*f = NodeForm{
		seq:                nextSeq,
		active:             true,
		bindExistingHost:   true,
		origHostID:         hostID,
		origHostSyncSource: item.HostSyncSource,
		origHostAliases:    slices.Clone(item.Aliases),
		origHostTags:       slices.Clone(item.Tags),
		syncSourceLabel:    syncLabel,
		focus:              NodeFieldID,
		fields:             newNodeFormFields(),
	}
	f.setFieldTexts([NodeFormFieldCount]string{
		NodeFieldEndpoint:    item.Endpoint,
		NodeFieldAuthMode:    authModeOptions()[0],
		NodeFieldPrivilege:   privilegeOptions()[0],
		NodeFieldDescription: item.Description,
	})
}

func (f *NodeForm) OpenEdit(item HostItem) {
	f.secretBuf.close()
	group, otherTags := splitGroupTag(item.Tags)
	authIdx := max(slices.Index(authModeOptions(), item.AuthMode), 0)
	privLabel := formatPrivilegeOption(item.PrivilegeMethod, item.PrivilegeNonInteractive)
	privIdx := max(slices.Index(privilegeOptions(), privLabel), 0)
	origIdentID, userVal, cred := resolveEditableIdentityFields(item)
	if item.IdentityInherited() {
		authIdx = 0
	}
	syncLabel := item.SyncSourceLabel
	if syncLabel == "" {
		syncLabel = FormatSyncSource(item.NodeSyncSource)
	}
	nextSeq := f.seq + 1
	*f = NodeForm{
		seq:                 nextSeq,
		active:              true,
		isEdit:              true,
		origNodeID:          item.NodeID,
		origHostID:          item.HostID,
		origIdentID:         origIdentID,
		origNodeSyncSource:  item.NodeSyncSource,
		origHostSyncSource:  item.HostSyncSource,
		origIdentSyncSource: item.IdentSyncSource,
		origHostAliases:     slices.Clone(item.HostAliases),
		syncSourceLabel:     syncLabel,
		focus:               NodeFieldEndpoint,
		fields:              newNodeFormFields(),
		authIdx:             authIdx,
		privIdx:             privIdx,
	}
	f.setFieldTexts([NodeFormFieldCount]string{
		NodeFieldID:          item.NodeID,
		NodeFieldEndpoint:    item.Endpoint,
		NodeFieldUser:        userVal,
		NodeFieldAuthMode:    authModeOptions()[authIdx],
		NodeFieldCredential:  cred,
		NodeFieldAliases:     strings.Join(item.Aliases, ","),
		NodeFieldTags:        strings.Join(otherTags, ","),
		NodeFieldGroup:       group,
		NodeFieldPrivilege:   privilegeOptions()[privIdx],
		NodeFieldProfiles:    strings.Join(item.Profiles, ","),
		NodeFieldDescription: item.Description,
	})
}

func (f *NodeForm) setFieldTexts(initial [NodeFormFieldCount]string) {
	for i, val := range initial {
		f.fields[i].SetText(val)
	}
	f.origValues = initial
}

func resolveEditableIdentityFields(item HostItem) (origIdentID, userVal, cred string) {
	directID, ok := item.DirectIdentityID.Get()
	if !ok {
		return "", "", ""
	}
	cred = item.KeyPath
	if item.AuthMode == AuthModePasswordRef {
		cred = item.PasswordRef
	}
	return directID, item.User, cred
}

func (f *NodeForm) Close() {
	f.secretBuf.close()
	f.picker.Close()
	if f.active {
		f.seq++
	}
	f.active = false
	f.origHostAliases = nil
	f.submitting = false
	f.probing = false
	f.err = nil
}

func (f *NodeForm) ClearSecrets() {
	if f == nil {
		return
	}
	f.secretBuf.close()
}

func (f *NodeForm) Seq() uint64 {
	if f == nil {
		return 0
	}
	return f.seq
}
func (f *NodeForm) Active() bool         { return f != nil && f.active }
func (f *NodeForm) IsEdit() bool         { return f != nil && f.isEdit }
func (f *NodeForm) IsBindHost() bool     { return f != nil && f.bindExistingHost }
func (f *NodeForm) OrigHostID() string   { return f.origHostID }
func (f *NodeForm) Focus() NodeFormField { return f.focus }

func (f *NodeForm) AuthMode() string {
	if f == nil {
		return ""
	}
	return f.fields[NodeFieldAuthMode].Text()
}

func (f *NodeForm) FieldReadOnly(field NodeFormField) bool {
	if f == nil || field != NodeFieldCredential {
		return false
	}
	mode := f.fields[NodeFieldAuthMode].Text()
	return mode == AuthModeAgent || mode == AuthModePasswordPrompt
}

func (f *NodeForm) FieldMasked(field NodeFormField) bool {
	return f != nil && field == NodeFieldCredential && f.fields[NodeFieldAuthMode].Text() == AuthModePassword
}

func (f *NodeForm) SecretByteLen() int {
	if f == nil {
		return 0
	}
	return f.secretBuf.byteLen()
}

func (f *NodeForm) SecretRuneCount() int {
	if f == nil {
		return 0
	}
	return f.secretBuf.runeCount()
}

func (f *NodeForm) Value(field NodeFormField) string {
	if f == nil || field < 0 || int(field) >= NodeFormFieldCount {
		return ""
	}
	if f.FieldMasked(field) {
		return f.secretBuf.maskedDisplay()
	}
	if f.FieldReadOnly(field) {
		return ""
	}
	return f.fields[field].Text()
}

func (f *NodeForm) FocusedIsText() bool {
	if f.PickerActive() {
		return true
	}
	return f != nil && f.active && !f.focus.IsEnumField() && !f.FieldReadOnly(f.focus)
}

func (f *NodeForm) CursorCol() int {
	if f.PickerActive() {
		return f.picker.FilterCursorCol()
	}
	if !f.FocusedIsText() {
		return 0
	}
	if f.FieldMasked(f.focus) {
		return f.secretBuf.cursorCol()
	}
	cp := f.fields[f.focus]
	_, col := cp.VisibleWindow(0)
	return col
}

func (f *NodeForm) FieldViewport(field NodeFormField, maxCols int) (visible string, cursorCol int) {
	if f == nil || field < 0 || int(field) >= NodeFormFieldCount || f.FieldReadOnly(field) {
		return "", 0
	}
	if f.FieldMasked(field) {
		return f.secretBuf.viewport(maxCols)
	}
	cp := f.fields[field]
	return cp.VisibleWindow(maxCols)
}

func (f *NodeForm) Viewport(maxCols int) (visible string, cursorCol int) {
	if f == nil {
		return "", 0
	}
	return f.FieldViewport(f.focus, maxCols)
}

func (f *NodeForm) SyncSourceLabel() string { return f.syncSourceLabel }

func (f *NodeForm) HostAliases() []string {
	if f == nil || !f.active || len(f.origHostAliases) == 0 {
		return nil
	}
	return slices.Clone(f.origHostAliases)
}
func (f *NodeForm) Submitting() bool               { return f != nil && f.submitting }
func (f *NodeForm) Probing() bool                  { return f != nil && f.probing }
func (f *NodeForm) ProbeFeedback() domi18n.Message { return f.probeFeedback }
func (f *NodeForm) Err() error                     { return f.err }

func (f *NodeForm) SetSaveResult(err error) {
	f.submitting = false
	if err == nil {
		f.Close()
		return
	}
	f.secretBuf.wipe()
	f.err = err
}

func (f *NodeForm) SetProbeResult(msg domi18n.Message, err error) {
	f.probing = false
	if err != nil {
		var zeroMsg domi18n.Message
		f.err = err
		f.probeFeedback = zeroMsg
		return
	}
	f.err = nil
	f.probeFeedback = msg
}

func (f *NodeForm) MarkValidationErr(err error) {
	f.submitting = false
	f.err = err
}

func (f *NodeForm) ProbeTarget() string {
	nodeID := strings.TrimSpace(f.Value(NodeFieldID))
	if f.isEdit && strings.TrimSpace(f.origNodeID) != "" && !f.isProbeTargetDirty() {
		return strings.TrimSpace(f.origNodeID)
	}
	ep := formatProbeEndpoint(f.Value(NodeFieldEndpoint))
	if ep == "" {
		return nodeID
	}
	user := strings.TrimSpace(f.Value(NodeFieldUser))
	if user != "" {
		return user + "@" + ep
	}
	return ep
}

func (f *NodeForm) isProbeTargetDirty() bool {
	return !endpointsInputEqual(f.Value(NodeFieldEndpoint), f.origValues[NodeFieldEndpoint]) ||
		strings.TrimSpace(f.Value(NodeFieldUser)) != strings.TrimSpace(f.origValues[NodeFieldUser])
}

func (f *NodeForm) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !f.active {
		return ModalNone
	}
	if f.picker.Active() {
		f.handlePickerKey(msg)
		return ModalNone
	}
	if f.tryOpenFocusedPicker(msg) {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		f.Close()
		return ModalCanceled
	case "ctrl+t":
		if !f.probing {
			f.probing = true
			f.err = nil
			return ModalProbeRequested
		}
		return ModalNone
	case "tab", "down":
		f.moveFocus(1)
		return ModalNone
	case "shift+tab", "up":
		f.moveFocus(-1)
		return ModalNone
	case "enter", "ctrl+s":
		if f.submitting {
			return ModalNone
		}
		return ModalSubmitted
	default:
		f.editFocusedField(msg)
		return ModalNone
	}
}

func (f *NodeForm) HandlePaste(text string) bool {
	if !f.active {
		return false
	}
	if f.picker.Active() {
		return f.picker.HandlePaste(text)
	}
	if f.focus.IsEnumField() || f.FieldReadOnly(f.focus) {
		return false
	}
	if f.FieldMasked(f.focus) {
		if f.submitting {
			return false
		}
		if f.secretBuf.handlePaste(text) {
			f.err = nil
			return true
		}
		return false
	}
	if f.fields[f.focus].InsertPaste(text) {
		f.onTextFieldMutated()
		return true
	}
	return false
}

func (f *NodeForm) moveFocus(delta int) {
	next := (int(f.focus) + delta + NodeFormFieldCount) % NodeFormFieldCount
	f.focus = NodeFormField(next)
}

func (f *NodeForm) cycleOption(delta int) {
	switch f.focus {
	case NodeFieldAuthMode:
		opts := authModeOptions()
		prevMode := opts[f.authIdx]
		f.authIdx = (f.authIdx + delta + len(opts)) % len(opts)
		nextMode := opts[f.authIdx]
		if prevMode == AuthModePassword && nextMode != AuthModePassword {
			f.secretBuf.close()
		} else if prevMode != AuthModePassword && nextMode == AuthModePassword {
			f.secretBuf.open()
		}
		f.fields[NodeFieldAuthMode].SetText(nextMode)
		f.err = nil
	case NodeFieldPrivilege:
		opts := privilegeOptions()
		f.privIdx = (f.privIdx + delta + len(opts)) % len(opts)
		f.fields[NodeFieldPrivilege].SetText(opts[f.privIdx])
		f.err = nil
	}
}

func (f *NodeForm) editFocusedField(msg tea.KeyPressMsg) {
	if f.focus.IsEnumField() {
		f.handleEnumFieldKey(msg)
		return
	}
	if f.FieldReadOnly(f.focus) {
		return
	}
	if f.FieldMasked(f.focus) {
		if !f.submitting && f.secretBuf.handleEditKey(msg) {
			f.err = nil
		}
		return
	}
	if EditLineBuf(&f.fields[f.focus], msg) {
		f.onTextFieldMutated()
	}
}

func (f *NodeForm) handleEnumFieldKey(msg tea.KeyPressMsg) {
	switch msg.String() {
	case "left":
		f.cycleOption(-1)
	case "right", "space", " ":
		f.cycleOption(1)
	default:
		if msg.Code == tea.KeySpace || msg.Text == " " {
			f.cycleOption(1)
		}
	}
}

func (f *NodeForm) onTextFieldMutated() {
	f.err = nil
	if f.focus == NodeFieldID {
		f.idManuallyEdited = true
	} else if f.isEdit && !f.idManuallyEdited && (f.focus == NodeFieldEndpoint || f.focus == NodeFieldUser) {
		f.tryLiveSyncDerivedNodeID()
	}
}

func (f *NodeForm) tryLiveSyncDerivedNodeID() {
	origID, err := inventory.ParseNodeID(strings.TrimSpace(f.origNodeID))
	if err != nil {
		return
	}
	oldEP, err1 := netaddr.ParseEndpoint(strings.TrimSpace(f.origValues[NodeFieldEndpoint]))
	newEP, err2 := netaddr.ParseEndpoint(strings.TrimSpace(f.Value(NodeFieldEndpoint)))
	oldU, err3 := option.ParseUsername(strings.TrimSpace(f.origValues[NodeFieldUser]))
	newU, err4 := option.ParseUsername(strings.TrimSpace(f.Value(NodeFieldUser)))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return
	}
	if oldEP.Equal(newEP) && oldU.Equal(newU) {
		f.fields[NodeFieldID].SetText(origID.String())
		return
	}
	if nextID, matched := inventory.DeriveNodeIDFromTemplate(origID, oldU, oldEP, newU, newEP); matched {
		f.fields[NodeFieldID].SetText(nextID.String())
	}
}
