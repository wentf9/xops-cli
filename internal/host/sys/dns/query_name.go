package dns

import (
	"net/netip"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

// dnsQueryName 表示经过严格语法校验并完整保真根锚定语义（尾点 '.'）的不可变 DNS 查询名；
// 零值恒无效（fail-closed）。
//   - wireName：ASCII 小写无尾点规范域名，用于 DNS 线缆编码、按域分流匹配与元信息记录；
//   - systemName：透传给 OS SystemBackend 的查询名，rootAnchored 为 true 时显式保留尾点 '.' 阻断 OS 二次搜索域展开；
//   - rootAnchored：输入是否显式根锚定（尾点 '.'）或经 search_domains 拼接锁定；
//   - singleLabel：wireName 是否为单标签主机名（决定是否参与单标签 search_domains 展开）。
//
//xops:opaque
//xops:failclosed
type dnsQueryName struct {
	wireName     string
	systemName   string
	rootAnchored bool
	singleLabel  bool
	valid        bool
}

// IsValid 报告 dnsQueryName 是否经由构造器校验有效。
func (q dnsQueryName) IsValid() bool {
	return q.valid && q.wireName != "" && q.systemName != ""
}

// IsZero 报告 dnsQueryName 是否为无效零值。
func (q dnsQueryName) IsZero() bool {
	return !q.IsValid()
}

// WireName 返回无尾点小写规范域名；无效零值返回空串。
func (q dnsQueryName) WireName() string {
	if !q.IsValid() {
		return ""
	}
	return q.wireName
}

// SystemName 返回保真根锚定尾点的 OS 查询名；无效零值返回空串。
func (q dnsQueryName) SystemName() string {
	if !q.IsValid() {
		return ""
	}
	return q.systemName
}

// IsRootAnchored 报告查询名是否已锚定根域（显式尾点或经搜索域拼接锁定）。
func (q dnsQueryName) IsRootAnchored() bool {
	return q.IsValid() && q.rootAnchored
}

// IsSingleLabel 报告查询名是否为单标签主机名（不含 '.'）。
func (q dnsQueryName) IsSingleLabel() bool {
	return q.IsValid() && q.singleLabel
}

// withSearchDomain 将非根锚定单标签查询名与规范搜索域 dom 拼接为根锚定候选名：
//   - 输入无效或拼接后总长超过 RFC 1035 253 字节上限时返回零值无效 dnsQueryName{}（调用方以 IsValid() 判定）；
//   - 显式置 rootAnchored=true 且 systemName 附带尾点 '.'，防止 OS SystemBackend 二次追加搜索域。
func (q dnsQueryName) withSearchDomain(dom string) dnsQueryName {
	if !q.IsValid() || q.rootAnchored || !q.singleLabel || dom == "" {
		return dnsQueryName{}
	}
	if len(q.wireName)+1+len(dom) > maxDNSDecodedNameBytes {
		return dnsQueryName{}
	}
	cand, err := parseDNSQueryName(q.wireName + "." + dom + ".")
	if err != nil {
		return dnsQueryName{}
	}
	return cand
}

// parseDNSQueryName 一次性完成 DNS 查询名合法性校验与规范化：
//   - 经 netaddr.HasForbiddenTextChar 拒绝非 UTF-8、空白、控制字符、Unicode Cf 与行/段分隔符；
//   - 至多剥离 1 个末尾根点 '.'（保真 rootAnchored），拒绝空串、裸 "."、多尾点 ".."；
//   - 委托 netaddr.ParseCanonicalHost 严格拒绝前导 '.'、中间 ".."、超 63B 标签、超 253B 总长、
//     首尾 '-'、IP 字面量及 inet_aton 十六进制/纯数字伪装。
func parseDNSQueryName(raw string) (dnsQueryName, error) {
	if raw == "" {
		return dnsQueryName{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	if netaddr.HasForbiddenTextChar(raw) {
		return dnsQueryName{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "host"))
	}
	rootAnchored := strings.HasSuffix(raw, ".")
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" {
		return dnsQueryName{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	if strings.HasSuffix(trimmed, ".") {
		return dnsQueryName{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", raw))
	}
	ch, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil {
		return dnsQueryName{}, domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	if !ch.IsDNS() {
		return dnsQueryName{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", raw))
	}
	wire := ch.String()
	sys := wire
	if rootAnchored {
		sys = wire + "."
	}
	return dnsQueryName{
		wireName:     wire,
		systemName:   sys,
		rootAnchored: rootAnchored,
		singleLabel:  !strings.ContainsRune(wire, '.'),
		valid:        true,
	}, nil
}

// lookupIPInput 表示 LookupIP 入口解析后的二态合法目标（纯 IP 字面量或严格校验的 dnsQueryName）。
type lookupIPInput struct {
	name    dnsQueryName
	literal netip.Addr
	isIP    bool
}

// parseLookupIPInput 解析并校验 LookupIP 入参：
// 拒绝非法文本字符；对无尾点 IP 字面量同步执行 netaddr.ValidateIPv6Zone 校验；
// 其余输入统一交由 parseDNSQueryName 构造保真根锚定的 dnsQueryName。
func parseLookupIPInput(raw string) (lookupIPInput, error) {
	if raw == "" {
		return lookupIPInput{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	if netaddr.HasForbiddenTextChar(raw) {
		return lookupIPInput{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "host"))
	}
	if !strings.HasSuffix(raw, ".") {
		if addr, err := netip.ParseAddr(raw); err == nil {
			if zErr := netaddr.ValidateIPv6Zone(addr.Zone()); zErr != nil {
				return lookupIPInput{}, domi18n.WrapSentinel(ports.ErrInvalidArgument, zErr)
			}
			return lookupIPInput{literal: addr, isIP: true}, nil
		}
	}
	name, err := parseDNSQueryName(raw)
	if err != nil {
		return lookupIPInput{}, err
	}
	return lookupIPInput{name: name}, nil
}
