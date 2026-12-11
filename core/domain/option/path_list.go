package option

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:failclosed
type PathEntryKind uint8

//xops:failclosed
type PathListState uint8

const (
	PathEntryInvalid PathEntryKind = iota
	PathEntryLiteral
	PathEntryTemplate
)
const (
	PathListUnset PathListState = iota
	PathListDisabled
	PathListSet
)

func (k PathEntryKind) String() string {
	return enumNameOr(uint8(k), "invalid", "literal", "template")
}
func (s PathListState) String() string {
	return enumNameOr(uint8(s)+1, "invalid", "unset", "disabled", "set")
}

//xops:opaque
//xops:failclosed
type PathEntry struct {
	raw  string
	kind PathEntryKind
}

func ParsePathEntry(raw string) (PathEntry, error) {
	tok, err := parsePathEntryRaw(raw, ErrInvalidPathList, ErrInvalidPercentInput)
	if err != nil {
		return PathEntry{}, err
	}
	return pathEntryFromToken(tok), nil
}
func pathEntryFromToken(t pathToken) PathEntry {
	kind := PathEntryLiteral
	if t.isTemplate {
		kind = PathEntryTemplate
	}
	return PathEntry{t.raw, kind}
}

func (e PathEntry) IsValid() bool       { return e.kind == PathEntryLiteral || e.kind == PathEntryTemplate }
func (e PathEntry) IsZero() bool        { return !e.IsValid() }
func (e PathEntry) Kind() PathEntryKind { return e.kind }
func (e PathEntry) IsTemplate() bool    { return e.kind == PathEntryTemplate }
func (e PathEntry) String() string      { return e.raw }
func (e PathEntry) Equal(o PathEntry) bool {
	return e.IsValid() && o.IsValid() && e.kind == o.kind && e.raw == o.raw
}
func (e PathEntry) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, e.raw, e.IsValid(), ErrInvalidPathList)
}
func (e PathEntry) MarshalText() ([]byte, error)  { return e.AppendText(nil) }
func (e *PathEntry) UnmarshalText(t []byte) error { return um(e, t, ParsePathEntry) }

func dedupPathEntries(entries []PathEntry) ([]PathEntry, error) {
	return buildDedupSlice(entries, domi18n.EF(ErrInvalidPathList, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "path_entry")))
}
func parsePathTokens(rawItems []string, allowMixedNone bool) (PathListState, []PathEntry, bool, error) {
	st, toks, term, err := parsePathTokensRaw(rawItems, allowMixedNone, ErrInvalidPathList, ErrInvalidPercentInput)
	if err != nil {
		return PathListUnset, nil, false, err
	}
	var items []PathEntry
	if len(toks) > 0 {
		items = make([]PathEntry, len(toks))
		for i, tok := range toks {
			items[i] = pathEntryFromToken(tok)
		}
	}
	return st, items, term, nil
}
func buildPathState(entries []PathEntry) (PathListState, []PathEntry, error) {
	if len(entries) == 0 {
		return PathListUnset, nil, nil
	}
	items, err := dedupPathEntries(entries)
	if err != nil {
		return PathListUnset, items, err
	}
	return PathListSet, items, nil
}

type pathSetBase struct {
	state PathListState
	items []PathEntry
}

func (b pathSetBase) State() PathListState  { return b.state }
func (b pathSetBase) IsUnset() bool         { return b.state == PathListUnset }
func (b pathSetBase) IsDisabled() bool      { return b.state == PathListDisabled }
func (b pathSetBase) IsSet() bool           { return b.state == PathListSet }
func (b pathSetBase) IsZero() bool          { return b.state == PathListUnset }
func (b pathSetBase) DefaultsAllowed() bool { return b.state == PathListUnset }
func (b pathSetBase) Items() []PathEntry    { return slices.Clone(b.items) }
func (b pathSetBase) RawItems() []string    { return formatDedupSlice(b.items) }

// PathList accumulates IdentityFile/CertificateFile; 'none' absorbs lower layers and `terminated` right-seals accumulation to preserve associativity.
//
//xops:opaque
//xops:failclosed
type PathList struct {
	pathSetBase
	terminated bool
}

func UnsetPathList() PathList    { return PathList{} }
func DisabledPathList() PathList { return PathList{pathSetBase{state: PathListDisabled}, true} }
func NewPathList(entries ...PathEntry) (PathList, error) {
	st, items, err := buildPathState(entries)
	return PathList{pathSetBase{st, items}, false}, err
}
func ParsePathListEntries(rawItems []string) (PathList, error) {
	st, items, term, err := parsePathTokens(rawItems, true)
	return PathList{pathSetBase{st, items}, term}, err
}

func (p PathList) Terminated() bool { return p.state == PathListDisabled || p.terminated }
func (p PathList) clone() PathList {
	return PathList{pathSetBase{p.state, slices.Clone(p.items)}, p.terminated}
}
func (p PathList) Equal(o PathList) bool {
	return p.state == o.state && p.Terminated() == o.Terminated() && slices.Equal(p.items, o.items)
}
func FoldPathLists(ls ...PathList) PathList {
	return foldMonoid(UnsetPathList(), PathList.Compose, ls)
}
func (p PathList) Compose(lower PathList) PathList {
	if p.state == PathListUnset {
		return lower.clone()
	}
	if p.Terminated() || lower.state == PathListUnset {
		return p.clone()
	}
	if lower.state == PathListDisabled {
		return PathList{pathSetBase{PathListSet, slices.Clone(p.items)}, true}
	}
	return PathList{pathSetBase{PathListSet, composeDedupSlice(p.items, lower.items)}, lower.terminated}
}

//xops:opaque
//xops:failclosed
type KnownHostsList struct{ pathSetBase }

func UnsetKnownHostsList() KnownHostsList { return KnownHostsList{} }
func DisabledKnownHostsList() KnownHostsList {
	return KnownHostsList{pathSetBase{state: PathListDisabled}}
}
func NewKnownHostsList(entries ...PathEntry) (KnownHostsList, error) {
	st, items, err := buildPathState(entries)
	return KnownHostsList{pathSetBase{st, items}}, err
}
func ParseKnownHostsList(rawItems []string) (KnownHostsList, error) {
	st, items, _, err := parsePathTokens(rawItems, false)
	return KnownHostsList{pathSetBase{st, items}}, err
}

func (k KnownHostsList) clone() KnownHostsList {
	return KnownHostsList{pathSetBase{k.state, slices.Clone(k.items)}}
}
func (k KnownHostsList) Equal(o KnownHostsList) bool {
	return k.state == o.state && slices.Equal(k.items, o.items)
}
func FoldKnownHostsLists(ls ...KnownHostsList) KnownHostsList {
	return foldMonoid(UnsetKnownHostsList(), KnownHostsList.Compose, ls)
}
func (k KnownHostsList) Compose(lo KnownHostsList) KnownHostsList {
	if k.state == PathListUnset {
		return lo.clone()
	}
	return k.clone()
}
