package dns

import (
	"net/netip"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type dnsQueryName struct {
	wireName     string
	systemName   string
	rootAnchored bool
	singleLabel  bool
	valid        bool
}

func (q dnsQueryName) IsValid() bool {
	return q.valid && q.wireName != "" && q.systemName != ""
}

func (q dnsQueryName) IsZero() bool {
	return !q.IsValid()
}

func (q dnsQueryName) WireName() string {
	if !q.IsValid() {
		return ""
	}
	return q.wireName
}

func (q dnsQueryName) SystemName() string {
	if !q.IsValid() {
		return ""
	}
	return q.systemName
}

func (q dnsQueryName) IsRootAnchored() bool {
	return q.IsValid() && q.rootAnchored
}

func (q dnsQueryName) IsSingleLabel() bool {
	return q.IsValid() && q.singleLabel
}

// withSearchDomain 拼接后强制置 rootAnchored=true 并为 systemName 附加尾点 '.'，阻断 OS 解析器二次追加搜索域；超 253B 返回零值跳过。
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

type lookupIPInput struct {
	name    dnsQueryName
	literal netip.Addr
	isIP    bool
}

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
