package simports

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSimMaxCNAMEHops = 16

func (r *DNSResolver) SetHost(host string, rawAddrs ...string) {
	r.SetSystemHost(host, rawAddrs...)
}

func (r *DNSResolver) SetCNAME(host, target string) {
	r.SetSystemCNAME(host, target)
}

func (r *DNSResolver) SetCNAMEChain(names ...string) {
	for i := 0; i+1 < len(names); i++ {
		r.SetSystemCNAME(names[i], names[i+1])
	}
}

func (r *DNSResolver) SetCNAMELoop(names ...string) {
	if len(names) == 0 {
		return
	}
	for i := range names {
		next := names[(i+1)%len(names)]
		r.SetSystemCNAME(names[i], next)
	}
}

func (r *DNSResolver) SetHostError(host string, err error) {
	r.SetError(host, err)
}

func (r *DNSResolver) SetRecords(host netaddr.CanonicalHost, recs ...ports.SSHFPRecord) {
	if !host.IsValid() {
		return
	}
	valid := slices.DeleteFunc(slices.Clone(recs), func(rec ports.SSHFPRecord) bool { return !rec.IsValid() })
	r.SetSystemSSHFP(host.String(), valid...)
}

func (r *DNSResolver) SetMaxCNAMEHops(maxHops int) {
	if maxHops <= 0 {
		maxHops = defaultSimMaxCNAMEHops
	}
	r.withLock(func() { r.maxCNAMEHops = maxHops })
}

func (r *DNSResolver) SetFollowCNAMEChain(follow bool) {
	r.withLock(func() { r.followCNAMEChain = follow })
}

func (r *DNSResolver) HostLookupCount() uint64  { return r.ipLookups.Load() }
func (r *DNSResolver) CNAMELookupCount() uint64 { return r.cnameLookups.Load() }
func (r *DNSResolver) LookupCount() uint64      { return r.ipLookups.Load() + r.cnameLookups.Load() }
func (r *DNSResolver) RecordedQueries() []string {
	return r.Queries()
}

const (
	maxSimDNSHostLen  = 253
	maxSimDNSLabelLen = 63
)

func normalizeDNSHost(raw string) (string, bool) {
	if raw == "" || netaddr.HasForbiddenTextChar(raw) {
		return "", false
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if trimmed == "" || len(trimmed) > maxSimDNSHostLen || trimmed[0] == '.' || trimmed[len(trimmed)-1] == '.' {
		return "", false
	}
	buf := make([]byte, len(trimmed))
	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i < len(trimmed) && trimmed[i] != '.' {
			continue
		}
		if !writeNormalizedSimLabel(buf[start:i], trimmed[start:i]) {
			return "", false
		}
		if i < len(trimmed) {
			buf[i] = '.'
		}
		start = i + 1
	}
	return string(buf), true
}

func writeNormalizedSimLabel(dst []byte, label string) bool {
	if len(label) == 0 || len(label) > maxSimDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'A' && c <= 'Z':
			dst[i] = c + ('a' - 'A')
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-':
			dst[i] = c
		default:
			return false
		}
	}
	return true
}
