package playbook

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

const targetSelectorDomainTag = "xops.playbook.target_selector.v2"

//xops:opaque
//xops:failclosed
type PlaybookID struct{ value string }

//xops:opaque
//xops:failclosed
type StepID struct{ value string }

func ParsePlaybookID(raw string) (PlaybookID, error) {
	if err := validateIdentToken(raw, ErrInvalidPlaybookID); err != nil {
		return PlaybookID{}, err
	}
	return PlaybookID{raw}, nil
}
func ParseStepID(raw string) (StepID, error) {
	if err := validateIdentToken(raw, ErrInvalidStepID); err != nil {
		return StepID{}, err
	}
	return StepID{raw}, nil
}

func (id PlaybookID) IsValid() bool  { return id.value != "" }
func (id PlaybookID) IsZero() bool   { return id.value == "" }
func (id PlaybookID) String() string { return id.value }
func (id PlaybookID) Equal(o PlaybookID) bool {
	return id.IsValid() && o.IsValid() && id.value == o.value
}
func (id PlaybookID) Compare(o PlaybookID) int { return cmp.Compare(id.value, o.value) }
func (id PlaybookID) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, id.IsValid(), id.value, ErrInvalidPlaybookID)
}
func (id PlaybookID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *PlaybookID) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(id, PlaybookID{}, text, ParsePlaybookID)
}

func (id StepID) IsValid() bool        { return id.value != "" }
func (id StepID) IsZero() bool         { return id.value == "" }
func (id StepID) String() string       { return id.value }
func (id StepID) Equal(o StepID) bool  { return id.IsValid() && o.IsValid() && id.value == o.value }
func (id StepID) Compare(o StepID) int { return cmp.Compare(id.value, o.value) }
func (id StepID) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, id.IsValid(), id.value, ErrInvalidStepID)
}
func (id StepID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *StepID) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(id, StepID{}, text, ParseStepID)
}

//xops:opaque
//xops:failclosed
type OnErrorPolicy uint8

const (
	OnErrorInvalid OnErrorPolicy = iota
	OnErrorFailFast
	OnErrorContinue
	OnErrorAbort
)

func ParseOnErrorPolicy(raw string) (OnErrorPolicy, error) {
	return parseEnumByName(raw, OnErrorFailFast, OnErrorAbort, OnErrorInvalid, OnErrorPolicy.String, ErrInvalidOnErrorPolicy)
}

func AllowedOnErrorPolicies() []string {
	return []string{"fail_fast", "continue", "abort"}
}
func (p OnErrorPolicy) IsValid() bool { return p >= OnErrorFailFast && p <= OnErrorAbort }
func (p OnErrorPolicy) IsZero() bool  { return p == OnErrorInvalid }
func (p OnErrorPolicy) String() string {
	return enumName(uint8(p), "invalid", "invalid", "fail_fast", "continue", "abort")
}
func (p OnErrorPolicy) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, p.IsValid(), p.String(), ErrInvalidOnErrorPolicy)
}
func (p OnErrorPolicy) MarshalText() ([]byte, error) { return p.AppendText(nil) }
func (p *OnErrorPolicy) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(p, OnErrorInvalid, text, ParseOnErrorPolicy)
}

//xops:opaque
//xops:failclosed
type FileMode struct {
	bits  uint32
	valid bool
}

func NewFileMode(bits uint32) (FileMode, error) {
	if bits > maxFileMode {
		return FileMode{}, domi18n.EF(ErrInvalidFileMode, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", fmt.Sprintf("0%o", bits)))
	}
	return FileMode{bits: bits, valid: true}, nil
}
func ParseFileMode(raw string) (FileMode, error) {
	if len(raw) < 3 || len(raw) > 4 || hasForbiddenStrictText(raw) {
		return FileMode{}, domi18n.EF(ErrInvalidFileMode, domi18n.KeyPlaybookOctalModeInvalid, domi18n.BoundStr("value", raw))
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '7' {
			return FileMode{}, domi18n.EF(ErrInvalidFileMode, domi18n.KeyPlaybookOctalModeInvalid, domi18n.BoundStr("value", raw))
		}
	}
	parsed, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return FileMode{}, domi18n.WrapSentinel(ErrInvalidFileMode, err)
	}
	return NewFileMode(uint32(parsed))
}

func (m FileMode) IsValid() bool { return m.valid && m.bits <= maxFileMode }
func (m FileMode) IsZero() bool  { return !m.IsValid() }
func (m FileMode) Bits() uint32  { return algebraic.OrZero(m.IsValid(), m.bits) }
func (m FileMode) String() string {
	if m.IsValid() {
		return fmt.Sprintf("%04o", m.bits)
	}
	return ""
}
func (m FileMode) Equal(o FileMode) bool { return m.IsValid() && o.IsValid() && m.bits == o.bits }
func (m FileMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.IsValid(), m.String(), ErrInvalidFileMode)
}
func (m FileMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }
func (m *FileMode) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(m, FileMode{}, text, ParseFileMode)
}

type TargetSelectorSpec struct {
	All          bool
	Nodes        []inventory.NodeID
	Tags         []inventory.Tag
	ExcludeNodes []inventory.NodeID
	ExcludeTags  []inventory.Tag
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type TargetSelector struct {
	all          bool
	nodes        []inventory.NodeID
	tags         []inventory.Tag
	excludeNodes []inventory.NodeID
	excludeTags  []inventory.Tag
	valid        bool
}

func NewTargetSelector(spec TargetSelectorSpec) (TargetSelector, error) {
	nodes, err := canonicalizeOrdered(spec.Nodes, maxSelectorItems, inventory.NodeID.IsZero, inventory.NodeID.Compare, inventory.NodeID.Equal, ErrInvalidTargetSelector)
	if err != nil {
		return TargetSelector{}, err
	}
	tags, err := canonicalizeTags(spec.Tags, maxSelectorItems, ErrInvalidTargetSelector)
	if err != nil {
		return TargetSelector{}, err
	}
	exNodes, err := canonicalizeOrdered(spec.ExcludeNodes, maxSelectorItems, inventory.NodeID.IsZero, inventory.NodeID.Compare, inventory.NodeID.Equal, ErrInvalidTargetSelector)
	if err != nil {
		return TargetSelector{}, err
	}
	exTags, err := canonicalizeTags(spec.ExcludeTags, maxSelectorItems, ErrInvalidTargetSelector)
	if err != nil {
		return TargetSelector{}, err
	}
	if !spec.All && len(nodes) == 0 && len(tags) == 0 {
		return TargetSelector{}, domi18n.EF(ErrInvalidTargetSelector, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "all, nodes, tags"))
	}
	if hasSortedOverlap(nodes, exNodes, inventory.NodeID.Compare) || hasSortedOverlap(tags, exTags, inventory.Tag.Compare) {
		return TargetSelector{}, domi18n.EF(ErrInvalidTargetSelector, domi18n.KeyPlaybookSelectorOverlap)
	}
	return TargetSelector{spec.All, nodes, tags, exNodes, exTags, true}, nil
}

func canonicalizeTags(raw []inventory.Tag, limit int, baseErr error) ([]inventory.Tag, error) {
	return canonicalizeOrdered(raw, limit, inventory.Tag.IsZero, inventory.Tag.Compare, inventory.Tag.Equal, baseErr)
}

func canonicalizeOrdered[T any](raw []T, limit int, isZero func(T) bool, cmpFn func(T, T) int, eqFn func(T, T) bool, baseErr error) ([]T, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > limit || slices.ContainsFunc(raw, isZero) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "selector"))
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, cmpFn)
	return slices.CompactFunc(out, eqFn), nil
}

func hasSortedOverlap[T any](a, b []T, cmpFn func(T, T) int) bool {
	return slices.ContainsFunc(a, func(x T) bool { _, found := slices.BinarySearchFunc(b, x, cmpFn); return found })
}

func (s TargetSelector) IsValid() bool {
	return s.valid && (s.all || len(s.nodes) > 0 || len(s.tags) > 0)
}
func (s TargetSelector) IsZero() bool                     { return !s.IsValid() }
func (s TargetSelector) All() bool                        { return s.IsValid() && s.all }
func (s TargetSelector) Nodes() []inventory.NodeID        { return slices.Clone(s.nodes) }
func (s TargetSelector) Tags() []inventory.Tag            { return slices.Clone(s.tags) }
func (s TargetSelector) ExcludeNodes() []inventory.NodeID { return slices.Clone(s.excludeNodes) }
func (s TargetSelector) ExcludeTags() []inventory.Tag     { return slices.Clone(s.excludeTags) }

func (s TargetSelector) Matches(id inventory.NodeID, nodeTags []inventory.Tag) bool {
	if !s.IsValid() || !id.IsValid() {
		return false
	}
	if _, excluded := slices.BinarySearchFunc(s.excludeNodes, id, inventory.NodeID.Compare); excluded || anyTagInSorted(nodeTags, s.excludeTags) {
		return false
	}
	if s.all {
		return true
	}
	_, byNode := slices.BinarySearchFunc(s.nodes, id, inventory.NodeID.Compare)
	return byNode || anyTagInSorted(nodeTags, s.tags)
}

// MatchesNode checks NodeID, all Node.Aliases, and Tags as the canonical selector SSOT; prefer over Matches for managed nodes.
func (s TargetSelector) MatchesNode(node inventory.Node) bool {
	if !s.IsValid() || !node.IsValid() {
		return false
	}
	return s.MatchesNodeWithAliases(node.ID(), node.Aliases(), node.Tags())
}

func (s TargetSelector) MatchesNodeWithAliases(id inventory.NodeID, aliases []inventory.Alias, tags []inventory.Tag) bool {
	if !s.IsValid() || !id.IsValid() {
		return false
	}
	if idOrAliasesInSorted(id, aliases, s.excludeNodes) || anyTagInSorted(tags, s.excludeTags) {
		return false
	}
	if s.all {
		return true
	}
	return idOrAliasesInSorted(id, aliases, s.nodes) || anyTagInSorted(tags, s.tags)
}

func idOrAliasesInSorted(id inventory.NodeID, aliases []inventory.Alias, sorted []inventory.NodeID) bool {
	if len(sorted) == 0 {
		return false
	}
	if _, found := slices.BinarySearchFunc(sorted, id, inventory.NodeID.Compare); found {
		return true
	}
	for _, a := range aliases {
		aStr := a.String()
		if _, found := slices.BinarySearchFunc(sorted, aStr, func(cand inventory.NodeID, target string) int {
			return cmp.Compare(cand.String(), target)
		}); found {
			return true
		}
	}
	return false
}

func anyTagInSorted(candidates, sorted []inventory.Tag) bool {
	if len(candidates) == 0 || len(sorted) == 0 {
		return false
	}
	for _, t := range candidates {
		if t.IsValid() {
			if _, found := slices.BinarySearchFunc(sorted, t, inventory.Tag.Compare); found {
				return true
			}
		}
	}
	return false
}

func (s TargetSelector) Equal(o TargetSelector) bool {
	return s.IsValid() && o.IsValid() && s.all == o.all &&
		slices.EqualFunc(s.nodes, o.nodes, inventory.NodeID.Equal) &&
		slices.EqualFunc(s.tags, o.tags, inventory.Tag.Equal) &&
		slices.EqualFunc(s.excludeNodes, o.excludeNodes, inventory.NodeID.Equal) &&
		slices.EqualFunc(s.excludeTags, o.excludeTags, inventory.Tag.Equal)
}

func (s TargetSelector) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !s.valid || !s.IsValid() {
		return ErrInvalidTargetSelector
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(targetSelectorDomainTag)
	enc.writeBool(s.all)
	writeStringers(enc, s.nodes)
	writeStringers(enc, s.tags)
	writeStringers(enc, s.excludeNodes)
	writeStringers(enc, s.excludeTags)
	return enc.err
}
