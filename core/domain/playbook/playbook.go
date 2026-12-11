package playbook

import (
	jsonv2 "encoding/json/v2"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	stepDomainTag     = "xops.playbook.step.v2"
	playbookDomainTag = "xops.playbook.ast.v2"
)

type StepSpec struct {
	ID         StepID
	Name       string
	Action     StepAction
	OnError    algebraic.Option[OnErrorPolicy]
	WhenTags   []inventory.Tag
	Retries    uint8
	RetryDelay algebraic.Option[algebraic.Duration]
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type Step struct {
	id         StepID
	name       string
	action     StepAction
	onError    algebraic.Option[OnErrorPolicy]
	whenTags   []inventory.Tag
	retries    uint8
	retryDelay algebraic.Option[algebraic.Duration]
	valid      bool
}

func NewStep(spec StepSpec) (Step, error) {
	if !spec.ID.IsValid() {
		return Step{}, domi18n.WrapSentinel(ErrInvalidStep, ErrInvalidStepID)
	}
	if len(spec.Name) > maxNameBytes || hasForbiddenStrictText(spec.Name) {
		return Step{}, domi18n.EF(ErrInvalidStep, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "step.name"))
	}
	if p, ok := spec.OnError.Get(); ok && !p.IsValid() {
		return Step{}, domi18n.WrapSentinel(ErrInvalidStep, ErrInvalidOnErrorPolicy)
	}
	action, err := cloneStepAction(spec.Action)
	if err != nil {
		return Step{}, domi18n.WrapSentinel(ErrInvalidStep, err)
	}
	if err := validateStepRetry(action.Kind(), spec.Retries, spec.RetryDelay); err != nil {
		return Step{}, err
	}
	whenTags, err := canonicalizeTags(spec.WhenTags, maxStepTags, ErrInvalidStep)
	if err != nil {
		return Step{}, err
	}
	return Step{
		id: spec.ID, name: spec.Name, action: action, onError: spec.OnError,
		whenTags: whenTags, retries: spec.Retries, retryDelay: spec.RetryDelay, valid: true,
	}, nil
}

func validateStepRetry(kind StepActionKind, retries uint8, delay algebraic.Option[algebraic.Duration]) error {
	if retries > MaxStepRetries {
		return domi18n.EF(
			ErrInvalidStep,
			domi18n.KeyCommonFieldMaxExceeded,
			domi18n.Str("field", "step.retries"),
			domi18n.Uint64("value", uint64(retries)),
			domi18n.Uint64("max", uint64(MaxStepRetries)),
		)
	}
	if kind == StepActionKindEnsure && (retries > 0 || delay.IsSome()) {
		return domi18n.EF(ErrInvalidStep, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "ensure"), domi18n.Str("second", "step.retries"))
	}
	if d, ok := delay.Get(); ok {
		if retries == 0 {
			return domi18n.EF(ErrInvalidStep, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "step.retry_delay"))
		}
		if !d.IsPositive() {
			return domi18n.EF(ErrInvalidStep, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "step.retry_delay"))
		}
	}
	return nil
}

func isStepRetryValid(kind StepActionKind, retries uint8, delay algebraic.Option[algebraic.Duration]) bool {
	if retries > MaxStepRetries || (kind == StepActionKindEnsure && (retries > 0 || delay.IsSome())) {
		return false
	}
	d, hasDelay := delay.Get()
	return !hasDelay || (retries > 0 && d.IsPositive())
}

func (s Step) IsValid() bool {
	return s.valid && s.id.IsValid() && s.action != nil && s.action.IsValid() &&
		isStepRetryValid(s.action.Kind(), s.retries, s.retryDelay)
}
func (s Step) IsZero() bool { return !s.IsValid() }
func (s Step) ID() StepID   { return s.id }
func (s Step) Name() string { return s.name }
func (s Step) Action() StepAction {
	if s.IsValid() {
		return mustCloneValidAction(s.action)
	}
	return nil
}
func (s Step) OnError() algebraic.Option[OnErrorPolicy] { return s.onError }
func (s Step) WhenTags() []inventory.Tag                { return slices.Clone(s.whenTags) }
func (s Step) Retries() uint8                           { return algebraic.OrZero(s.IsValid(), s.retries) }
func (s Step) RetryDelay() algebraic.Option[algebraic.Duration] {
	return algebraic.OrZero(s.IsValid(), s.retryDelay)
}
func (s Step) MatchesTags(nodeTags []inventory.Tag) bool {
	return s.IsValid() && (len(s.whenTags) == 0 || anyTagInSorted(nodeTags, s.whenTags))
}
func (s Step) Equal(o Step) bool {
	return s.IsValid() && o.IsValid() && s.id.Equal(o.id) && s.name == o.name &&
		EqualStepAction(s.action, o.action) && algebraic.EqualOption(s.onError, o.onError) &&
		slices.EqualFunc(s.whenTags, o.whenTags, inventory.Tag.Equal) &&
		s.retries == o.retries && equalOptionFunc(s.retryDelay, o.retryDelay, algebraic.Duration.Equal)
}

func (s Step) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !s.valid || !s.IsValid() {
		return ErrInvalidStep
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(stepDomainTag)
	enc.writeString(s.id.String())
	enc.writeString(s.name)
	if enc.err == nil {
		enc.fail(writeStepActionCanonical(w, s.action))
	}
	if p, ok := s.onError.Get(); ok {
		enc.writeUint8(1)
		enc.writeUint8(uint8(p))
	} else {
		enc.writeUint8(0)
	}
	writeStringers(enc, s.whenTags)
	enc.writeUint8(s.retries)
	writeOptDuration(enc, s.retryDelay)
	return enc.err
}

type PlaybookSpec struct {
	Version     uint32
	ID          PlaybookID
	Name        string
	Description string
	OnError     OnErrorPolicy
	Target      TargetSelector
	Settings    algebraic.Option[PlaybookSettings]
	Vars        map[string]string
	Steps       algebraic.NonEmpty[Step]
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type Playbook struct {
	version        uint32
	id             PlaybookID
	name           string
	description    string
	onError        OnErrorPolicy
	target         TargetSelector
	settings       algebraic.Option[PlaybookSettings]
	vars           []kvEntry
	steps          algebraic.NonEmpty[Step]
	snapshotDigest security.Digest //xops:hash-exclude:由 Playbook.WriteCanonical 派生的不可变规范快照摘要
	valid          bool
}

func NewPlaybook(spec PlaybookSpec) (Playbook, error) {
	if err := validatePlaybookHeader(spec); err != nil {
		return Playbook{}, err
	}
	vars, err := canonicalizeKVMap(spec.Vars, maxVarsCount, maxVarValBytes, isValidVarKey, true)
	if err != nil {
		return Playbook{}, domi18n.WrapSentinel(ErrInvalidPlaybook, err)
	}
	steps, err := cloneAndValidateSteps(spec.Steps)
	if err != nil {
		return Playbook{}, err
	}
	pb := Playbook{
		version: VersionV2, id: spec.ID, name: spec.Name, description: spec.Description,
		onError: spec.OnError, target: spec.Target, settings: spec.Settings,
		vars: vars, steps: steps, valid: true,
	}
	digest, err := digestCanonical(pb.WriteCanonical)
	if err != nil {
		return Playbook{}, domi18n.WrapSentinel(ErrInvalidPlaybook, err)
	}
	pb.snapshotDigest = digest
	return pb, nil
}

func validatePlaybookHeader(spec PlaybookSpec) error {
	st, hasSettings := spec.Settings.Get()
	switch {
	case spec.Version != VersionV2:
		return domi18n.WrapSentinel(ErrUnsupportedVersion, domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "version"), domi18n.Uint64("value", uint64(spec.Version))))
	case !spec.ID.IsValid():
		return domi18n.WrapSentinel(ErrInvalidPlaybook, ErrInvalidPlaybookID)
	case spec.Name == "" || len(spec.Name) > maxNameBytes || hasForbiddenStrictText(spec.Name) || !hasVisibleText(spec.Name):
		return domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "playbook.name"))
	case len(spec.Description) > maxDescriptionBytes || hasForbiddenStrictText(spec.Description):
		return domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "playbook.description"))
	case !spec.OnError.IsValid():
		return domi18n.WrapSentinel(ErrInvalidPlaybook, ErrInvalidOnErrorPolicy)
	case !spec.Target.IsValid():
		return domi18n.WrapSentinel(ErrInvalidPlaybook, ErrInvalidTargetSelector)
	case hasSettings && !st.IsValid():
		return domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "settings"))
	}
	return nil
}

func cloneAndValidateSteps(raw algebraic.NonEmpty[Step]) (algebraic.NonEmpty[Step], error) {
	if !raw.IsValid() {
		return algebraic.Zero[algebraic.NonEmpty[Step]](), domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "steps"))
	}
	slice := raw.Slice()
	if len(slice) > maxStepsPerPlaybook {
		return algebraic.Zero[algebraic.NonEmpty[Step]](), domi18n.EF(
			ErrInvalidPlaybook,
			domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "steps"),
			domi18n.Int("count", len(slice)),
			domi18n.Int("limit", maxStepsPerPlaybook),
		)
	}
	seen, cloned := make(map[StepID]bool, len(slice)), make([]Step, len(slice))
	for i, st := range slice {
		if !st.IsValid() {
			return algebraic.Zero[algebraic.NonEmpty[Step]](), domi18n.EF(ErrInvalidStep, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "steps"), domi18n.Int("index", i))
		}
		if seen[st.id] {
			return algebraic.Zero[algebraic.NonEmpty[Step]](), domi18n.EF(
				ErrDuplicateStepID,
				domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "step_id"),
				domi18n.BoundStr("value", st.id.String()),
			)
		}
		seen[st.id] = true
		cloned[i] = cloneValidStep(st)
	}
	return algebraic.NonEmptyFromSlice(cloned)
}

func cloneValidStep(st Step) Step {
	return Step{
		id: st.id, name: st.name, action: mustCloneValidAction(st.action), onError: st.onError,
		whenTags: slices.Clone(st.whenTags), retries: st.retries, retryDelay: st.retryDelay, valid: true,
	}
}

func (p Playbook) hasValidBody() bool {
	if !p.valid || p.version != VersionV2 || !p.id.IsValid() || p.name == "" || !p.onError.IsValid() || !p.target.IsValid() || !p.steps.IsValid() {
		return false
	}
	st, hasSettings := p.settings.Get()
	return !hasSettings || st.IsValid()
}

func (p Playbook) IsValid() bool {
	return p.hasValidBody() && p.snapshotDigest.IsValid()
}
func (p Playbook) IsZero() bool           { return !p.IsValid() }
func (p Playbook) Version() uint32        { return p.version }
func (p Playbook) ID() PlaybookID         { return p.id }
func (p Playbook) Name() string           { return p.name }
func (p Playbook) Description() string    { return p.description }
func (p Playbook) OnError() OnErrorPolicy { return p.onError }
func (p Playbook) Target() TargetSelector { return p.target }
func (p Playbook) Settings() algebraic.Option[PlaybookSettings] {
	return algebraic.OrZero(p.IsValid(), p.settings)
}
func (p Playbook) Vars() map[string]string         { return kvSliceToMap(p.vars) }
func (p Playbook) Steps() algebraic.NonEmpty[Step] { return p.steps }
func (p Playbook) Digest() security.Digest         { return p.snapshotDigest }

func (p Playbook) VarValue(key string) (string, bool) { return lookupKV(p.vars, key) }

func (p Playbook) StepSlice() []Step {
	if !p.IsValid() {
		return nil
	}
	src := p.steps.Slice()
	out := make([]Step, len(src))
	for i, st := range src {
		out[i] = cloneValidStep(st)
	}
	return out
}

func (p Playbook) StepByID(id StepID) (Step, int, bool) {
	if !p.IsValid() || !id.IsValid() {
		return Step{}, -1, false
	}
	for i, st := range p.steps.Slice() {
		if st.id.Equal(id) {
			return cloneValidStep(st), i, true
		}
	}
	return Step{}, -1, false
}

func (p Playbook) EffectiveOnError(step Step) OnErrorPolicy {
	if !p.IsValid() || !step.IsValid() {
		return OnErrorInvalid
	}
	return step.onError.OrElse(p.onError)
}

func (p Playbook) CanonicalJSON() ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidPlaybook
	}
	return jsonv2.Marshal(p, jsonv2.Deterministic(true))
}

func (p Playbook) Equal(o Playbook) bool {
	return p.IsValid() && o.IsValid() && p.version == o.version && p.id.Equal(o.id) &&
		p.name == o.name && p.description == o.description && p.onError == o.onError &&
		p.target.Equal(o.target) && equalOptionFunc(p.settings, o.settings, PlaybookSettings.Equal) &&
		slices.Equal(p.vars, o.vars) && p.snapshotDigest.Equal(o.snapshotDigest) &&
		slices.EqualFunc(p.steps.Slice(), o.steps.Slice(), Step.Equal)
}

func (p Playbook) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.hasValidBody() {
		return ErrInvalidPlaybook
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(playbookDomainTag)
	enc.writeUint32(p.version)
	enc.writeString(p.id.String())
	enc.writeString(p.name)
	enc.writeString(p.description)
	enc.writeUint8(uint8(p.onError))
	if enc.err == nil {
		enc.fail(p.target.WriteCanonical(w))
	}
	writeOptPlaybookSettings(enc, p.settings)
	enc.writeKVs(p.vars)
	steps := p.steps.Slice()
	enc.writeUint64(uint64(len(steps)))
	for _, st := range steps {
		if enc.err == nil {
			enc.fail(st.WriteCanonical(w))
		}
	}
	return enc.err
}

func writeOptPlaybookSettings(enc *canonicalEncoder, v algebraic.Option[PlaybookSettings]) {
	st, ok := v.Get()
	enc.writeBool(ok)
	if ok && enc.err == nil {
		enc.fail(st.WriteCanonical(enc.w))
	}
}
