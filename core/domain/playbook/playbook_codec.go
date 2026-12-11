package playbook

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type optActionWire struct {
	val *stepActionWire
	set bool
}

func (o optActionWire) IsZero() bool { return !o.set || o.val == nil }

func (o optActionWire) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !o.set || o.val == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return jsonv2.MarshalEncode(enc, o.val)
}

func (o *optActionWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONNullForbidden)
	}
	var w stepActionWire
	if err := jsonv2.UnmarshalDecode(dec, &w, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	o.val, o.set = &w, true
	return nil
}

type (
	targetSelectorWire struct {
		All          bool               `json:"all,omitzero"`
		Nodes        []inventory.NodeID `json:"nodes,omitzero"`
		Tags         []inventory.Tag    `json:"tags,omitzero"`
		ExcludeNodes []inventory.NodeID `json:"exclude_nodes,omitzero"`
		ExcludeTags  []inventory.Tag    `json:"exclude_tags,omitzero"`
	}
	stepActionWire struct {
		Kind          algebraic.Option[StepActionKind]            `json:"kind"`
		Command       string                                      `json:"command,omitzero"`
		Source        algebraic.Option[pathalg.LocalSourcePath]   `json:"source,omitzero"`
		SymlinkPolicy algebraic.Option[pathalg.SymlinkPolicy]     `json:"symlink_policy,omitzero"`
		Dest          algebraic.Option[pathalg.RemotePath]        `json:"dest,omitzero"`
		Args          []string                                    `json:"args,omitzero"`
		Profile       algebraic.Option[execution.LaunchProfile]   `json:"profile,omitzero"`
		WorkDir       algebraic.Option[pathalg.RemotePath]        `json:"work_dir,omitzero"`
		Env           map[string]string                           `json:"env,omitzero"`
		Timeout       algebraic.Option[algebraic.Duration]        `json:"timeout,omitzero"`
		Privilege     algebraic.Option[inventory.PrivilegePolicy] `json:"privilege,omitzero"`
		Vars          map[string]string                           `json:"vars,omitzero"`
		Mode          algebraic.Option[FileMode]                  `json:"mode,omitzero"`
		Overwrite     algebraic.Option[bool]                      `json:"overwrite,omitzero"`
		Atomic        algebraic.Option[bool]                      `json:"atomic,omitzero"`
		Check         optActionWire                               `json:"check,omitzero"`
		Action        optActionWire                               `json:"action,omitzero"`
		MaxRetries    algebraic.Option[uint8]                     `json:"max_retries,omitzero"`
	}
	stepWire struct {
		ID         algebraic.Option[StepID]             `json:"id"`
		Name       string                               `json:"name,omitzero"`
		Action     optActionWire                        `json:"action"`
		OnError    algebraic.Option[OnErrorPolicy]      `json:"on_error,omitzero"`
		WhenTags   []inventory.Tag                      `json:"when_tags,omitzero"`
		Retries    algebraic.Option[uint8]              `json:"retries,omitzero"`
		RetryDelay algebraic.Option[algebraic.Duration] `json:"retry_delay,omitzero"`
	}
	playbookWire struct {
		Version     algebraic.Option[uint32]           `json:"version"`
		ID          algebraic.Option[PlaybookID]       `json:"id"`
		Name        algebraic.Option[string]           `json:"name"`
		Description string                             `json:"description,omitzero"`
		OnError     algebraic.Option[OnErrorPolicy]    `json:"on_error"`
		Target      algebraic.Option[TargetSelector]   `json:"target"`
		Settings    algebraic.Option[PlaybookSettings] `json:"settings,omitzero"`
		Vars        map[string]string                  `json:"vars,omitzero"`
		Steps       []Step                             `json:"steps"`
		Digest      algebraic.Option[security.Digest]  `json:"digest,omitzero"`
	}
)

func (s TargetSelector) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !s.IsValid() {
		return ErrInvalidTargetSelector
	}
	return jsonv2.MarshalEncode(enc, targetSelectorWire{
		All: s.all, Nodes: s.nodes, Tags: s.tags, ExcludeNodes: s.excludeNodes, ExcludeTags: s.excludeTags,
	})
}

func (s *TargetSelector) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, dec, ErrInvalidTargetSelector, func(w targetSelectorWire) (TargetSelector, error) {
		return NewTargetSelector(TargetSelectorSpec(w))
	})
}

func MarshalStepActionTo(enc *jsontext.Encoder, action StepAction) error {
	if enc == nil {
		return ErrNilWriter
	}
	w, err := encodeStepActionWire(action, 0)
	if err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, w)
}

func UnmarshalStepActionFrom(dec *jsontext.Decoder) (StepAction, error) {
	if dec == nil {
		return nil, ErrNilReceiver
	}
	var out StepAction
	err := unmarshalJSONStrict(&out, dec, ErrInvalidStepAction, func(w stepActionWire) (StepAction, error) {
		return decodeStepActionWire(w, 0)
	})
	return out, err
}

func (s StepShell) MarshalJSONTo(enc *jsontext.Encoder) error    { return MarshalStepActionTo(enc, &s) }
func (s StepScript) MarshalJSONTo(enc *jsontext.Encoder) error   { return MarshalStepActionTo(enc, &s) }
func (s StepCopy) MarshalJSONTo(enc *jsontext.Encoder) error     { return MarshalStepActionTo(enc, &s) }
func (s StepTemplate) MarshalJSONTo(enc *jsontext.Encoder) error { return MarshalStepActionTo(enc, &s) }
func (s StepEnsure) MarshalJSONTo(enc *jsontext.Encoder) error   { return MarshalStepActionTo(enc, &s) }

func encodeStepActionWire(a StepAction, depth int) (stepActionWire, error) {
	if a == nil || !a.IsValid() {
		return stepActionWire{}, ErrInvalidStepAction
	}
	if depth > 1 {
		return stepActionWire{}, ErrNestedEnsureForbidden
	}
	switch v := a.(type) {
	case *StepShell:
		return stepActionWire{
			Kind:      algebraic.Some(StepActionKindShell),
			Command:   v.command,
			Profile:   v.profile,
			WorkDir:   v.workDir,
			Env:       kvSliceToMap(v.env),
			Timeout:   v.timeout,
			Privilege: v.privilege,
		}, nil
	case *StepScript:
		return stepActionWire{
			Kind:          algebraic.Some(StepActionKindScript),
			Source:        algebraic.Some(v.source),
			SymlinkPolicy: algebraic.Some(v.symlinkPolicy),
			Args:          v.args,
			Profile:       v.profile,
			WorkDir:       v.workDir,
			Env:           kvSliceToMap(v.env),
			Timeout:       v.timeout,
			Privilege:     v.privilege,
		}, nil
	case *StepCopy:
		return stepActionWire{
			Kind:          algebraic.Some(StepActionKindCopy),
			Source:        algebraic.Some(v.source),
			SymlinkPolicy: algebraic.Some(v.symlinkPolicy),
			Dest:          algebraic.Some(v.dest),
			Mode:          v.mode,
			Overwrite:     optTrue(v.overwrite),
			Atomic:        optTrue(v.atomic),
		}, nil
	case *StepTemplate:
		return stepActionWire{
			Kind:          algebraic.Some(StepActionKindTemplate),
			Source:        algebraic.Some(v.source),
			SymlinkPolicy: algebraic.Some(v.symlinkPolicy),
			Dest:          algebraic.Some(v.dest),
			Vars:          kvSliceToMap(v.vars),
			Mode:          v.mode,
			Overwrite:     optTrue(v.overwrite),
			Atomic:        optTrue(v.atomic),
		}, nil
	case *StepEnsure:
		return encodeEnsureWire(v, depth)
	default:
		return stepActionWire{}, ErrInvalidStepAction
	}
}

func encodeEnsureWire(v *StepEnsure, depth int) (stepActionWire, error) {
	if depth > 0 {
		return stepActionWire{}, ErrNestedEnsureForbidden
	}
	cw, err := encodeStepActionWire(v.check, depth+1)
	if err != nil {
		return stepActionWire{}, err
	}
	aw, err := encodeStepActionWire(v.action, depth+1)
	if err != nil {
		return stepActionWire{}, err
	}
	w := stepActionWire{Kind: algebraic.Some(StepActionKindEnsure), Check: optActionWire{val: &cw, set: true}, Action: optActionWire{val: &aw, set: true}}
	if v.maxRetries > 0 {
		w.MaxRetries = algebraic.Some(v.maxRetries)
	}
	return w, nil
}

func decodeStepActionWire(w stepActionWire, depth int) (StepAction, error) {
	kind, ok := w.Kind.Get()
	if !ok {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "action.kind"))
	}
	mask := stepActionFieldMask(w)
	switch kind {
	case StepActionKindShell:
		return decodeShellWire(w, mask)
	case StepActionKindScript:
		return decodeScriptWire(w, mask)
	case StepActionKindCopy:
		return decodeCopyWire(w, mask)
	case StepActionKindTemplate:
		return decodeTemplateWire(w, mask)
	case StepActionKindEnsure:
		return decodeEnsureWire(w, mask, depth)
	default:
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "action.kind"), domi18n.Uint64("value", uint64(kind)))
	}
}

func optTrue(v bool) algebraic.Option[bool] {
	if v {
		return algebraic.Some(true)
	}
	return algebraic.None[bool]()
}

func stepActionFieldMask(w stepActionWire) uint16 {
	return maskFlags(
		w.Command != "", w.Source.IsSome(), w.SymlinkPolicy.IsSome(), w.Dest.IsSome(), w.Args != nil,
		w.Profile.IsSome() || w.WorkDir.IsSome() || w.Env != nil || w.Timeout.IsSome() || w.Privilege.IsSome(),
		w.Vars != nil, w.Mode.IsSome() || w.Overwrite.IsSome() || w.Atomic.IsSome(),
		w.Check.set || w.Action.set || w.MaxRetries.IsSome(),
	)
}

func decodeShellWire(w stepActionWire, mask uint16) (StepAction, error) {
	const allowed = (1 << 0) | (1 << 5)
	if w.Command == "" {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "action.command"))
	}
	if mask&^allowed != 0 {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "shell"))
	}
	return NewStepShell(StepShellSpec{
		Command: w.Command, Profile: w.Profile, WorkDir: w.WorkDir, Env: w.Env, Timeout: w.Timeout, Privilege: w.Privilege,
	})
}

func decodeScriptWire(w stepActionWire, mask uint16) (StepAction, error) {
	const allowed = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5)
	src, hasSrc := w.Source.Get()
	if !hasSrc {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "action.source"))
	}
	if mask&^allowed != 0 {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "script"))
	}
	return NewStepScript(StepScriptSpec{
		Source: src, SymlinkPolicy: w.SymlinkPolicy.OrElse(pathalg.SymlinkReject),
		Args: w.Args, Profile: w.Profile, WorkDir: w.WorkDir, Env: w.Env, Timeout: w.Timeout, Privilege: w.Privilege,
	})
}

func decodeCopyWire(w stepActionWire, mask uint16) (StepAction, error) {
	const allowed = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 7)
	src, hasSrc := w.Source.Get()
	dst, hasDst := w.Dest.Get()
	if !hasSrc || !hasDst {
		return nil, missingActionFieldsErr(hasSrc, "action.source", hasDst, "action.dest")
	}
	if mask&^allowed != 0 {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "copy"))
	}
	return NewStepCopy(StepCopySpec{src, w.SymlinkPolicy.OrElse(pathalg.SymlinkReject), dst, w.Mode, w.Overwrite.OrElse(false), w.Atomic.OrElse(false)})
}

func decodeTemplateWire(w stepActionWire, mask uint16) (StepAction, error) {
	const allowed = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 6) | (1 << 7)
	src, hasSrc := w.Source.Get()
	dst, hasDst := w.Dest.Get()
	if !hasSrc || !hasDst {
		return nil, missingActionFieldsErr(hasSrc, "action.source", hasDst, "action.dest")
	}
	if mask&^allowed != 0 {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "template"))
	}
	return NewStepTemplate(StepTemplateSpec{src, w.SymlinkPolicy.OrElse(pathalg.SymlinkReject), dst, w.Vars, w.Mode, w.Overwrite.OrElse(false), w.Atomic.OrElse(false)})
}

func decodeEnsureWire(w stepActionWire, mask uint16, depth int) (StepAction, error) {
	if depth > 0 {
		return nil, ErrNestedEnsureForbidden
	}
	hasCheck := w.Check.set && w.Check.val != nil
	hasAct := w.Action.set && w.Action.val != nil
	if !hasCheck || !hasAct {
		return nil, missingActionFieldsErr(hasCheck, "action.check", hasAct, "action.action")
	}
	if mask&^(1<<8) != 0 {
		return nil, domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "ensure"))
	}
	check, err := decodeStepActionWire(*w.Check.val, depth+1)
	if err != nil {
		return nil, err
	}
	action, err := decodeStepActionWire(*w.Action.val, depth+1)
	if err != nil {
		return nil, err
	}
	return NewStepEnsure(StepEnsureSpec{check, action, w.MaxRetries.OrElse(0)})
}

func missingActionFieldsErr(hasA bool, nameA string, hasB bool, nameB string) error {
	var missing []string
	if !hasA {
		missing = append(missing, nameA)
	}
	if !hasB {
		missing = append(missing, nameB)
	}
	return domi18n.EF(ErrInvalidStepAction, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", strings.Join(missing, ", ")))
}

func (s Step) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !s.IsValid() {
		return ErrInvalidStep
	}
	aw, err := encodeStepActionWire(s.action, 0)
	if err != nil {
		return err
	}
	w := stepWire{
		ID: algebraic.Some(s.id), Name: s.name, Action: optActionWire{val: &aw, set: true},
		OnError: s.onError, WhenTags: s.whenTags, RetryDelay: s.retryDelay,
	}
	if s.retries > 0 {
		w.Retries = algebraic.Some(s.retries)
	}
	return jsonv2.MarshalEncode(enc, w)
}

func (s *Step) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, dec, ErrInvalidStep, func(w stepWire) (Step, error) {
		id, okID := w.ID.Get()
		hasAction := w.Action.set && w.Action.val != nil
		if !okID || !hasAction {
			var missing []string
			if !okID {
				missing = append(missing, "step.id")
			}
			if !hasAction {
				missing = append(missing, "step.action")
			}
			return Step{}, domi18n.EF(ErrInvalidStep, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", strings.Join(missing, ", ")))
		}
		action, err := decodeStepActionWire(*w.Action.val, 0)
		if err != nil {
			return Step{}, domi18n.WrapSentinel(ErrInvalidStep, err)
		}
		return NewStep(StepSpec{
			ID: id, Name: w.Name, Action: action, OnError: w.OnError, WhenTags: w.WhenTags,
			Retries: w.Retries.OrElse(0), RetryDelay: w.RetryDelay,
		})
	})
}

func (p Playbook) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.IsValid() {
		return ErrInvalidPlaybook
	}
	return jsonv2.MarshalEncode(enc, playbookWire{
		Version: algebraic.Some(p.version), ID: algebraic.Some(p.id), Name: algebraic.Some(p.name),
		Description: p.description, OnError: algebraic.Some(p.onError), Target: algebraic.Some(p.target),
		Settings: p.settings, Vars: p.Vars(), Steps: p.steps.Slice(), Digest: algebraic.Some(p.snapshotDigest),
	})
}

func (p *Playbook) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(p, dec, ErrInvalidPlaybook, buildPlaybookFromWire)
}

func buildPlaybookFromWire(w playbookWire) (Playbook, error) {
	ver, okV := w.Version.Get()
	id, okID := w.ID.Get()
	name, okN := w.Name.Get()
	onErr, okE := w.OnError.Get()
	target, okT := w.Target.Get()
	if missing := collectMissingTopFields(okV, okID, okN, okE, okT); len(missing) > 0 {
		return Playbook{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", strings.Join(missing, ", ")))
	}
	steps, err := algebraic.NonEmptyFromSlice(w.Steps)
	if err != nil {
		return Playbook{}, domi18n.WrapSentinel(ErrInvalidPlaybook, err)
	}
	pb, err := NewPlaybook(PlaybookSpec{
		Version: ver, ID: id, Name: name, Description: w.Description,
		OnError: onErr, Target: target, Settings: w.Settings, Vars: w.Vars, Steps: steps,
	})
	if err != nil {
		return Playbook{}, err
	}
	if dig, hasDig := w.Digest.Get(); hasDig && !dig.Equal(pb.snapshotDigest) {
		return Playbook{}, ErrTamperedDigest
	}
	return pb, nil
}

func collectMissingTopFields(okV, okID, okN, okE, okT bool) []string {
	var missing []string
	if !okV {
		missing = append(missing, "version")
	}
	if !okID {
		missing = append(missing, "id")
	}
	if !okN {
		missing = append(missing, "name")
	}
	if !okE {
		missing = append(missing, "on_error")
	}
	if !okT {
		missing = append(missing, "target")
	}
	return missing
}
