package resolver

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const maxAuthRawTargetBytes = 512

// TargetAuthSubjectKind 表示离线目标策略主体反查的四态结果分类；零值 TargetAuthSubjectInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type TargetAuthSubjectKind uint8

const (
	TargetAuthSubjectInvalid         TargetAuthSubjectKind = iota // 无效或不可解析输入（失败关闭零值）
	TargetAuthSubjectManagedSingle                                // 精确命中单一托管节点
	TargetAuthSubjectManagedMultiple                              // 命中多个关联托管节点（需全量多主体求值防漏检）
	TargetAuthSubjectNonManaged                                   // 未命中任何托管节点，已归约非托管合法策略主体集合
)

// IsValid 报告 TargetAuthSubjectKind 是否为已定义有效状态。
func (k TargetAuthSubjectKind) IsValid() bool {
	return k >= TargetAuthSubjectManagedSingle && k <= TargetAuthSubjectNonManaged
}

// IsZero 报告 TargetAuthSubjectKind 是否为无效零值。
func (k TargetAuthSubjectKind) IsZero() bool { return !k.IsValid() }

// String 返回离线目标策略主体分类的规范英文标识。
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

// TargetAuthResolution 封装离线目标策略主体反查的不可变结果（零水化、零网络 DNS 副作用）；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type TargetAuthResolution struct {
	kind      TargetAuthSubjectKind
	primaryID string
	subjects  []string
	valid     bool
}

// IsValid 报告 TargetAuthResolution 是否经构造器有效生成并满足各状态不变量。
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

// IsZero 报告 TargetAuthResolution 是否为无效零值。
func (r TargetAuthResolution) IsZero() bool { return !r.IsValid() }

// Kind 返回离线反查命中的四态类别；无效零值返回 TargetAuthSubjectInvalid。
func (r TargetAuthResolution) Kind() TargetAuthSubjectKind {
	return pickIf(r.IsValid(), r.kind, TargetAuthSubjectInvalid)
}

// PrimaryID 返回单主体的规范主标识（ManagedMultiple 或无效零值恒返回空串）。
func (r TargetAuthResolution) PrimaryID() string {
	return pickIf(r.IsValid(), r.primaryID, "")
}

// Subjects 返回按字典序排序去重后的合法授权策略主体防御性拷贝；无效零值返回 nil。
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

// ResolveTargetAuthSubjects 在不执行节点水化（绝不因跳板环路、缺失凭据或损坏引用提前中止）的前提下，
// 对自由 SSH 目标输入剥离可选首尾空白、managed: 前缀、user@ 前缀及 :port/[ipv6]:port 包装，
// 按 Node ID/Alias → Host ID/Alias → CanonicalHost Endpoint 全量收集全部关联托管节点；
// 若未命中任何托管节点，则归约去包装、小写与压缩 IPv6 形式并过滤合法 security.IsValidNodeID 主体。
func ResolveTargetAuthSubjects(g inventory.Graph, rawTarget string) TargetAuthResolution {
	spec := extractAuthTargetSpec(rawTarget)
	if !spec.valid {
		return TargetAuthResolution{}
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
	if len(s) >= len(managedPrefix) && strings.EqualFold(s[:len(managedPrefix)], managedPrefix) {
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
	lowerHost := strings.ToLower(spec.host)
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
