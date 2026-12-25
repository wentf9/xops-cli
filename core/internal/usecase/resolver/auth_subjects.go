package resolver

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const maxAuthRawTargetBytes = 512

//xops:opaque
//xops:failclosed
type TargetAuthSubjectKind uint8

const (
	TargetAuthSubjectInvalid TargetAuthSubjectKind = iota
	TargetAuthSubjectManagedSingle
	TargetAuthSubjectManagedMultiple
	TargetAuthSubjectNonManaged
)

func (k TargetAuthSubjectKind) IsValid() bool {
	return k >= TargetAuthSubjectManagedSingle && k <= TargetAuthSubjectNonManaged
}

func (k TargetAuthSubjectKind) IsZero() bool { return !k.IsValid() }

func (k TargetAuthSubjectKind) String() string {
	switch k {
	case TargetAuthSubjectManagedSingle:
		return "managed_single"
	case TargetAuthSubjectManagedMultiple:
		return "managed_multiple"
	case TargetAuthSubjectNonManaged:
		return "non_managed"
	default:
		return "invalid"
	}
}

//xops:opaque
//xops:failclosed
type TargetAuthResolution struct {
	kind      TargetAuthSubjectKind
	primaryID string
	subjects  []string
	valid     bool
}

func (r TargetAuthResolution) IsValid() bool {
	if !r.valid || !r.kind.IsValid() || len(r.subjects) == 0 {
		return false
	}
	if slices.ContainsFunc(r.subjects, func(s string) bool { return !security.IsValidNodeID(s) }) {
		return false
	}
	switch r.kind {
	case TargetAuthSubjectManagedSingle:
		return r.primaryID != "" && len(r.subjects) == 1 && r.subjects[0] == r.primaryID
	case TargetAuthSubjectManagedMultiple:
		return r.primaryID == "" && len(r.subjects) >= 2
	case TargetAuthSubjectNonManaged:
		return security.IsValidNodeID(r.primaryID)
	default:
		return false
	}
}

func (r TargetAuthResolution) IsZero() bool { return !r.IsValid() }

func (r TargetAuthResolution) Kind() TargetAuthSubjectKind {
	if !r.IsValid() {
		return TargetAuthSubjectInvalid
	}
	return r.kind
}

func (r TargetAuthResolution) PrimaryID() string {
	return algebraic.OrZero(r.IsValid(), r.primaryID)
}

func (r TargetAuthResolution) Subjects() []string {
	if !r.IsValid() {
		return nil
	}
	return slices.Clone(r.subjects)
}

type authTargetSpec struct {
	host      string
	canonHost algebraic.Option[netaddr.CanonicalHost]
	port      algebraic.Option[uint16]
	valid     bool
}

func ResolveTargetAuthSubjects(g inventory.Graph, rawTarget string) TargetAuthResolution {
	return ResolveTargetAuthSubjectsWithOptions(g, rawTarget, option.UnsetOptionLayer())
}

func ResolveTargetAuthSubjectsWithOptions(g inventory.Graph, rawTarget string, cliOpts option.OptionLayer) TargetAuthResolution {
	if err := cliOpts.Validate(); err != nil {
		return TargetAuthResolution{}
	}
	spec := extractAuthTargetSpec(rawTarget)
	if !spec.valid {
		return TargetAuthResolution{}
	}
	if cliPort, ok := cliOpts.Port().Get(); ok {
		spec.port = algebraic.Some(cliPort)
	}
	if managed := collectAuthManagedNodeIDs(g, spec); len(managed) > 0 {
		if len(managed) == 1 {
			return TargetAuthResolution{
				kind:      TargetAuthSubjectManagedSingle,
				primaryID: managed[0],
				subjects:  managed,
				valid:     true,
			}
		}
		return TargetAuthResolution{
			kind:     TargetAuthSubjectManagedMultiple,
			subjects: managed,
			valid:    true,
		}
	}
	return buildNonManagedAuthResolution(spec)
}

func extractAuthTargetSpec(rawTarget string) authTargetSpec {
	if !utf8.ValidString(rawTarget) || hasControlOrFormatChar(rawTarget) {
		return authTargetSpec{}
	}
	s := strings.TrimSpace(rawTarget)
	if s == "" || len(s) > maxAuthRawTargetBytes || netaddr.HasForbiddenTextChar(s) {
		return authTargetSpec{}
	}
	const managedPrefix = "managed:"
	if len(s) >= len(managedPrefix) && netaddr.EqualFoldASCII(s[:len(managedPrefix)], managedPrefix) {
		s = strings.TrimSpace(s[len(managedPrefix):])
		if s == "" || netaddr.HasForbiddenTextChar(s) {
			return authTargetSpec{}
		}
	}
	if atCount := strings.Count(s, "@"); atCount > 1 {
		return authTargetSpec{}
	} else if atCount == 1 {
		userPart, afterAt, _ := strings.Cut(s, "@")
		if userPart == "" || afterAt == "" {
			return authTargetSpec{}
		}
		s = afterAt
	}
	return splitAuthHostPort(s)
}

func hasControlOrFormatChar(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	})
}

func splitAuthHostPort(s string) authTargetSpec {
	if s == "" {
		return authTargetSpec{}
	}
	if s[0] == '[' {
		return splitBracketedAuthHostPort(s)
	}
	if strings.ContainsAny(s, "[]") {
		return authTargetSpec{}
	}
	switch strings.Count(s, ":") {
	case 0:
		return authTargetSpec{host: s, canonHost: parseCanonicalHostOpt(s), valid: true}
	case 1:
		h, pStr, _ := strings.Cut(s, ":")
		if h == "" {
			return authTargetSpec{}
		}
		port, err := netaddr.ParsePort(pStr)
		if err != nil {
			return authTargetSpec{}
		}
		return authTargetSpec{
			host:      h,
			canonHost: parseCanonicalHostOpt(h),
			port:      algebraic.Some(port),
			valid:     true,
		}
	default:
		ch, err := netaddr.ParseCanonicalHost(s)
		if err != nil || !ch.IsIPv6() {
			return authTargetSpec{}
		}
		return authTargetSpec{host: s, canonHost: algebraic.Some(ch), valid: true}
	}
}

func splitBracketedAuthHostPort(s string) authTargetSpec {
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx < 2 {
		return authTargetSpec{}
	}
	ch, err := netaddr.ParseCanonicalHost(s[:closeIdx+1])
	if err != nil || !ch.IsIPv6() {
		return authTargetSpec{}
	}
	inner := s[1:closeIdx]
	rest := s[closeIdx+1:]
	if rest == "" {
		return authTargetSpec{host: inner, canonHost: algebraic.Some(ch), valid: true}
	}
	if len(rest) < 2 || rest[0] != ':' {
		return authTargetSpec{}
	}
	port, err := netaddr.ParsePort(rest[1:])
	if err != nil {
		return authTargetSpec{}
	}
	return authTargetSpec{
		host:      inner,
		canonHost: algebraic.Some(ch),
		port:      algebraic.Some(port),
		valid:     true,
	}
}

func parseCanonicalHostOpt(raw string) algebraic.Option[netaddr.CanonicalHost] {
	ch, err := netaddr.ParseCanonicalHost(raw)
	if err != nil {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	return algebraic.Some(ch)
}

func collectAuthManagedNodeIDs(g inventory.Graph, spec authTargetSpec) []string {
	if !g.IsValid() {
		return nil
	}
	matchedHostIDs := collectAuthMatchedHostIDs(g, spec)
	seen := make(map[string]bool)
	var out []string
	for _, n := range g.Nodes() {
		if !nodeMatchesAuthSpec(n, spec.host, matchedHostIDs) {
			continue
		}
		id := n.ID().String()
		if !seen[id] && security.IsValidNodeID(id) {
			seen[id] = true
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func collectAuthMatchedHostIDs(g inventory.Graph, spec authTargetSpec) map[inventory.HostID]bool {
	effPort := spec.port.OrElse(netaddr.DefaultSSHPort)
	canon, hasCanon := spec.canonHost.Get()
	var matched map[inventory.HostID]bool
	for _, h := range g.Hosts() {
		if !hostMatchesAuthSpec(h, spec.host, canon, hasCanon, effPort) {
			continue
		}
		if matched == nil {
			matched = make(map[inventory.HostID]bool)
		}
		matched[h.ID()] = true
	}
	return matched
}

func hostMatchesAuthSpec(h inventory.Host, rawHost string, canon netaddr.CanonicalHost, hasCanon bool, effPort uint16) bool {
	if h.ID().String() == rawHost {
		return true
	}
	for _, a := range h.Aliases() {
		if a.String() == rawHost {
			return true
		}
	}
	return hasCanon && h.Endpoint().Host().Equal(canon) && h.Endpoint().Port() == effPort
}

func nodeMatchesAuthSpec(n inventory.Node, rawHost string, matchedHosts map[inventory.HostID]bool) bool {
	if nodeMatchesRawHost(n, rawHost) {
		return true
	}
	return matchedHosts[n.HostRef()]
}

func buildNonManagedAuthResolution(spec authTargetSpec) TargetAuthResolution {
	seen := make(map[string]bool, 4)
	subjects := make([]string, 0, 4)
	add := func(cand string) {
		if cand == "" || seen[cand] || !security.IsValidNodeID(cand) {
			return
		}
		seen[cand] = true
		subjects = append(subjects, cand)
	}
	primary := ""
	if ch, ok := spec.canonHost.Get(); ok {
		canon := ch.String()
		if security.IsValidNodeID(canon) {
			primary = canon
		}
		add(canon)
	}
	lowerHost := netaddr.ToLowerASCII(spec.host)
	add(lowerHost)
	add(spec.host)
	if primary == "" {
		if security.IsValidNodeID(spec.host) {
			primary = spec.host
		} else if security.IsValidNodeID(lowerHost) {
			primary = lowerHost
		}
	}
	if primary == "" || len(subjects) == 0 {
		return TargetAuthResolution{}
	}
	slices.Sort(subjects)
	return TargetAuthResolution{
		kind:      TargetAuthSubjectNonManaged,
		primaryID: primary,
		subjects:  subjects,
		valid:     true,
	}
}
