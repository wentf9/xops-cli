package tuiform

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

func (f *NodeForm) OpenCreateWithOptions(opts InventoryOptions) {
	f.OpenCreate()
	f.options = opts.Clone()
}

func (f *NodeForm) OpenBindHostWithOptions(item HostItem, opts InventoryOptions) {
	f.OpenBindHost(item)
	f.options = opts.Clone()
}

func (f *NodeForm) OpenEditWithOptions(item HostItem, opts InventoryOptions) {
	f.OpenEdit(item)
	f.options = opts.Clone()
}

func (f *NodeForm) SetOptions(opts InventoryOptions) {
	if f == nil {
		return
	}
	f.options = opts.Clone()
}

func (f *NodeForm) PickerActive() bool {
	return f != nil && f.active && f.picker.Active()
}

func (f *NodeForm) Picker() *OptionPicker {
	if f == nil {
		return nil
	}
	return &f.picker
}

func (f *NodeForm) FocusedFieldOptions() []OptionChoice {
	if f == nil || !f.active {
		return nil
	}
	return f.fieldOptions(f.focus)
}

func (f *NodeForm) fieldOptions(field NodeFormField) []OptionChoice {
	switch field {
	case NodeFieldTags:
		return choicesFromStrings(f.options.NodeTags)
	case NodeFieldGroup:
		return choicesFromStrings(f.options.Groups)
	case NodeFieldProfiles:
		return choicesFromProfiles(f.options.Profiles)
	case NodeFieldUser:
		return choicesFromStrings(f.options.Users)
	case NodeFieldCredential:
		switch f.AuthMode() {
		case AuthModePasswordRef:
			return choicesFromStrings(f.options.SecretRefs)
		case AuthModePrivateKey:
			return choicesFromStrings(f.options.KeyPaths)
		default:
			return nil
		}
	default:
		return nil
	}
}

func (f *NodeForm) FocusedFieldPickerMulti() bool {
	if f == nil {
		return false
	}
	return f.focus == NodeFieldTags || f.focus == NodeFieldProfiles
}

func (f *NodeForm) FocusedFieldPickerUsesCtrlOOnly() bool {
	if f == nil {
		return false
	}
	return f.focus == NodeFieldCredential && f.AuthMode() == AuthModePrivateKey
}

func (f *NodeForm) FocusedFieldOptionSelected(val string) bool {
	if f == nil {
		return false
	}
	if f.FocusedFieldPickerMulti() {
		return csvHasToken(f.fields[f.focus].Text(), val)
	}
	return strings.TrimSpace(f.fields[f.focus].Text()) == val
}

func (f *NodeForm) tryOpenFocusedPicker(msg tea.KeyPressMsg) bool {
	if f.submitting {
		return false
	}
	opts := f.FocusedFieldOptions()
	if len(opts) == 0 {
		return false
	}
	trigger := msg.String() == "ctrl+o" || (!f.FocusedFieldPickerUsesCtrlOOnly() && isSpaceKey(msg))
	if !trigger {
		return false
	}
	if f.FocusedFieldPickerMulti() {
		maxItems, errField := 0, "tags"
		if f.focus == NodeFieldProfiles {
			maxItems = inventory.MaxNodeProfiles
			errField = "profiles"
		}
		f.picker.OpenMulti(opts, f.fields[f.focus].Text(), maxItems, errField)
		return true
	}
	f.picker.OpenSingle(opts, f.fields[f.focus].Text(), f.FocusedFieldPickerUsesCtrlOOnly())
	return true
}

func (f *NodeForm) handlePickerKey(msg tea.KeyPressMsg) {
	done, confirmed := f.picker.HandleKey(msg)
	if !done || !confirmed {
		return
	}
	nextVal := f.picker.ResultText()
	if nextVal != f.fields[f.focus].Text() {
		f.fields[f.focus].SetText(nextVal)
		f.onTextFieldMutated()
	}
}
