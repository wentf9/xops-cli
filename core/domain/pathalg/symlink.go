package pathalg

import (
	"encoding"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = SymlinkPolicy(0)
	_ encoding.TextMarshaler   = SymlinkPolicy(0)
	_ encoding.TextUnmarshaler = (*SymlinkPolicy)(nil)
)

//xops:opaque
//xops:failclosed
type SymlinkPolicy uint8

const (
	SymlinkReject SymlinkPolicy = iota
	SymlinkContainedRelative
	SymlinkFollowOperatorSource
	SymlinkSkip
	SymlinkFollow
)

func ParseSymlinkPolicy(raw string) (SymlinkPolicy, error) {
	switch raw {
	case "reject":
		return SymlinkReject, nil
	case "contained_relative":
		return SymlinkContainedRelative, nil
	case "follow_operator_source":
		return SymlinkFollowOperatorSource, nil
	case "skip":
		return SymlinkSkip, nil
	case "follow":
		return SymlinkFollow, nil
	default:
		return SymlinkReject, domi18n.EF(ErrInvalidSymlinkPolicy, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "symlink_policy"), domi18n.BoundStr("value", raw))
	}
}

func (p SymlinkPolicy) IsValid() bool {
	return p == SymlinkReject || p == SymlinkContainedRelative || p == SymlinkFollowOperatorSource || p == SymlinkSkip || p == SymlinkFollow
}

func (p SymlinkPolicy) AllowsOperatorRead() bool {
	return p == SymlinkReject || p == SymlinkContainedRelative || p == SymlinkFollowOperatorSource
}

func (p SymlinkPolicy) AllowsContainedRelative() bool {
	return p == SymlinkContainedRelative
}

func (p SymlinkPolicy) AllowsOperatorFollow() bool {
	return p == SymlinkFollowOperatorSource
}

func (p SymlinkPolicy) AllowsSkip() bool {
	return p == SymlinkSkip
}

func (p SymlinkPolicy) AllowsDownloadFollow() bool {
	return p == SymlinkFollow
}

func (p SymlinkPolicy) String() string {
	switch p {
	case SymlinkReject:
		return "reject"
	case SymlinkContainedRelative:
		return "contained_relative"
	case SymlinkFollowOperatorSource:
		return "follow_operator_source"
	case SymlinkSkip:
		return "skip"
	case SymlinkFollow:
		return "follow"
	default:
		return "invalid"
	}
}

func (p SymlinkPolicy) AppendText(b []byte) ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidSymlinkPolicy
	}
	return append(b, p.String()...), nil
}

func (p SymlinkPolicy) MarshalText() ([]byte, error) { return p.AppendText(nil) }

func (p *SymlinkPolicy) UnmarshalText(text []byte) error {
	if p == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseSymlinkPolicy(string(text))
	if err != nil {
		*p = SymlinkReject
		return err
	}
	*p = parsed
	return nil
}

func ValidateSymlinkTarget(policy SymlinkPolicy, target string, linkDirDepth int) error {
	switch policy {
	case SymlinkReject, SymlinkSkip:
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "symlink"), domi18n.Str("state", policy.String()))
	case SymlinkContainedRelative:
		return ValidateContainedSymlink(target, linkDirDepth)
	case SymlinkFollowOperatorSource, SymlinkFollow:
		if target == "" || len(target) > MaxLocalPathBytes || hasForbiddenPathText(target) {
			return domi18n.WrapSentinel(ErrUnsafeSymlink, domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "symlink_target"), domi18n.BoundStr("value", target)))
		}
		return nil
	default:
		return domi18n.EF(ErrInvalidSymlinkPolicy, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "symlink_policy"), domi18n.Int("value", int(policy)))
	}
}

func ValidateContainedSymlink(target string, linkDirDepth int) error {
	if linkDirDepth < 0 {
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "link_dir_depth"))
	}
	if err := validateContainedSymlinkSyntax(target); err != nil {
		return err
	}
	depth := linkDirDepth
	for seg := range strings.SplitSeq(target, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			depth--
			if depth < 0 {
				return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", target), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonEscapesRoot)))
			}
		default:
			depth++
		}
	}
	return nil
}

func validateContainedSymlinkSyntax(target string) error {
	if target == "" {
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "symlink_target"))
	}
	if len(target) > MaxRemotePathBytes {
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "symlink_target"), domi18n.Int("size", len(target)), domi18n.Int("limit", MaxRemotePathBytes))
	}
	if hasForbiddenPathText(target) {
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "symlink_target"))
	}
	if strings.HasPrefix(target, "/") || strings.ContainsAny(target, `\:`) {
		return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", target), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonNonRelOrChar)))
	}
	for seg := range strings.SplitSeq(target, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if err := ValidateLocalComponent(seg); err != nil {
			return domi18n.WrapSentinel(ErrUnsafeSymlink, err)
		}
	}
	return nil
}

//xops:opaque
//xops:failclosed
type SymlinkBinding struct {
	link   LocalRootedDest
	target string
}

func NewSymlinkBinding(link LocalRootedDest, target string) (SymlinkBinding, error) {
	if !link.IsValid() {
		return SymlinkBinding{}, domi18n.WrapSentinel(ErrUnsafeSymlink, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "symlink_link")))
	}
	if target == "" || len(target) > MaxRemotePathBytes || hasForbiddenPathText(target) {
		return SymlinkBinding{}, domi18n.WrapSentinel(ErrUnsafeSymlink, domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "symlink_target"), domi18n.BoundStr("value", target)))
	}
	return SymlinkBinding{link: link, target: target}, nil
}

func (b SymlinkBinding) IsValid() bool { return b.link.IsValid() && b.target != "" }

func (b SymlinkBinding) Link() LocalRootedDest { return b.link }

func (b SymlinkBinding) Target() string { return b.target }

type foldedSymlinkIndex struct {
	exact  map[string]string
	folded map[string]foldedSymlinkRecord
}

type foldedSymlinkRecord struct {
	exactRel string
	target   string
}

func ValidateContainedSymlinkSet(bindings []SymlinkBinding) error {
	ordered := slices.Clone(bindings)
	slices.SortFunc(ordered, func(a, b SymlinkBinding) int { return a.link.Compare(b.link) })
	idx, err := buildFoldedSymlinkIndex(ordered)
	if err != nil {
		return err
	}
	for _, entry := range ordered {
		if err := validateBindingInGraph(idx, entry); err != nil {
			return err
		}
	}
	return nil
}

func ValidateContainedSymlinkChain(link LocalRootedDest, target string, staged []SymlinkBinding) error {
	added, err := NewSymlinkBinding(link, target)
	if err != nil {
		return err
	}
	combined := make([]SymlinkBinding, 0, len(staged)+1)
	combined = append(combined, staged...)
	combined = append(combined, added)
	return ValidateContainedSymlinkSet(combined)
}

func validateBindingInGraph(idx *foldedSymlinkIndex, entry SymlinkBinding) error {
	linkParts := entry.link.Segments()
	parentParts := linkParts[:len(linkParts)-1]
	if err := ValidateContainedSymlink(entry.target, len(parentParts)); err != nil {
		return err
	}
	if err := checkSymlinkParents(idx, parentParts); err != nil {
		return err
	}
	return walkContainedSymlinkChain(idx, entry.target, parentParts, splitRelPOSIXSegments(entry.target))
}

func buildFoldedSymlinkIndex(ordered []SymlinkBinding) (*foldedSymlinkIndex, error) {
	idx := &foldedSymlinkIndex{
		exact:  make(map[string]string, len(ordered)),
		folded: make(map[string]foldedSymlinkRecord, len(ordered)),
	}
	for _, entry := range ordered {
		if !entry.IsValid() {
			return nil, domi18n.WrapSentinel(ErrUnsafeSymlink, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "symlink_binding")))
		}
		rel := entry.link.rel
		folded, err := foldSlashPath(rel)
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrUnsafeSymlink, err)
		}
		if _, dup := idx.folded[folded]; dup {
			return nil, domi18n.WrapS(ErrUnsafeSymlink, ErrNameCollision, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "symlink"), domi18n.BoundStr("value", rel))
		}
		idx.exact[rel] = entry.target
		idx.folded[folded] = foldedSymlinkRecord{exactRel: rel, target: entry.target}
	}
	return idx, nil
}

func checkSymlinkParents(idx *foldedSymlinkIndex, parentParts []string) error {
	for i := range parentParts {
		prefix := strings.Join(parentParts[:i+1], "/")
		if _, found, err := lookupFoldedSymlink(idx, prefix); err != nil {
			return err
		} else if found {
			return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", prefix), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonAncestorLink)))
		}
	}
	return nil
}

func lookupFoldedSymlink(idx *foldedSymlinkIndex, rel string) (string, bool, error) {
	if target, ok := idx.exact[rel]; ok {
		return target, true, nil
	}
	folded, err := foldSlashPath(rel)
	if err != nil {
		return "", false, domi18n.WrapSentinel(ErrUnsafeSymlink, err)
	}
	if rec, ok := idx.folded[folded]; ok {
		return rec.target, true, nil
	}
	return "", false, nil
}

func walkContainedSymlinkChain(idx *foldedSymlinkIndex, origTarget string, startDir, initialQueue []string) error {
	cur := slices.Clone(startDir)
	queue := slices.Clone(initialQueue)
	hops, steps := 0, 0
	for len(queue) > 0 {
		steps++
		if steps > MaxSymlinkSteps {
			return domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "symlink_steps"), domi18n.Int("count", steps), domi18n.Int("limit", MaxSymlinkSteps))
		}
		var err error
		cur, queue, hops, err = stepContainedSymlink(idx, origTarget, cur, queue, hops)
		if err != nil {
			return err
		}
	}
	return nil
}

func stepContainedSymlink(idx *foldedSymlinkIndex, origTarget string, cur, queue []string, hops int) ([]string, []string, int, error) {
	seg := queue[0]
	queue = queue[1:]
	if seg == ".." {
		if len(cur) == 0 {
			return nil, nil, hops, domi18n.EF(
				ErrUnsafeSymlink,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", origTarget),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonChainEscapes)),
			)
		}
		return cur[:len(cur)-1], queue, hops, nil
	}
	candRel := strings.Join(append(slices.Clip(cur), seg), "/")
	symTarget, found, err := lookupFoldedSymlink(idx, candRel)
	if err != nil {
		return nil, nil, hops, err
	}
	if !found {
		return append(cur, seg), queue, hops, nil
	}
	hops++
	if hops > MaxSymlinkHops {
		return nil, nil, hops, domi18n.EF(ErrUnsafeSymlink, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "symlink_hops"), domi18n.Int("count", hops), domi18n.Int("limit", MaxSymlinkHops))
	}
	if err := ValidateContainedSymlink(symTarget, len(cur)); err != nil {
		return nil, nil, hops, err
	}
	return cur, append(splitRelPOSIXSegments(symTarget), queue...), hops, nil
}

func splitRelPOSIXSegments(target string) []string {
	var out []string
	for seg := range strings.SplitSeq(target, "/") {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return out
}
