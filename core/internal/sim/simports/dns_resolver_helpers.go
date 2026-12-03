package simports

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSimMaxCNAMEHops = 16

// SetHost 在系统 DNS 层注册主机地址（等价于 SetSystemHost），供单测与 TCK 快捷装配。
func (r *DNSResolver) SetHost(host string, rawAddrs ...string) {
	r.SetSystemHost(host, rawAddrs...)
}

// SetCNAME 在系统 DNS 层注册单跳 CNAME 映射（等价于 SetSystemCNAME）。
func (r *DNSResolver) SetCNAME(host, target string) {
	r.SetSystemCNAME(host, target)
}

// SetCNAMEChain 在系统 DNS 层批量注册多跳 CNAME 链（names[0] -> names[1] -> ... -> names[n-1]）。
func (r *DNSResolver) SetCNAMEChain(names ...string) {
	for i := 0; i+1 < len(names); i++ {
		r.SetSystemCNAME(names[i], names[i+1])
	}
}

// SetCNAMELoop 在系统 DNS 层注册首尾闭环的 CNAME 环路，用于验证防环截断。
func (r *DNSResolver) SetCNAMELoop(names ...string) {
	if len(names) == 0 {
		return
	}
	for i := range names {
		next := names[(i+1)%len(names)]
		r.SetSystemCNAME(names[i], next)
	}
}

// SetHostError 为指定主机注入确定性查询错误（等价于 SetError）。
func (r *DNSResolver) SetHostError(host string, err error) {
	r.SetError(host, err)
}

// SetRecords 在系统 DNS 层为指定规范主机注册有效 SSHFP 记录切片。
func (r *DNSResolver) SetRecords(host netaddr.CanonicalHost, recs ...ports.SSHFPRecord) {
	if !host.IsValid() {
		return
	}
	valid := slices.DeleteFunc(slices.Clone(recs), func(rec ports.SSHFPRecord) bool { return !rec.IsValid() })
	r.SetSystemSSHFP(host.String(), valid...)
}

// SetMaxCNAMEHops 配置解析器内部追链最大跳数上限（<= 0 恢复默认值 16）。
func (r *DNSResolver) SetMaxCNAMEHops(maxHops int) {
	if maxHops <= 0 {
		maxHops = defaultSimMaxCNAMEHops
	}
	r.withLock(func() { r.maxCNAMEHops = maxHops })
}

// SetFollowCNAMEChain 控制 LookupCNAME 是返回单跳下一规范名（false，默认）还是递归追链至终点（true）。
func (r *DNSResolver) SetFollowCNAMEChain(follow bool) {
	r.withLock(func() { r.followCNAMEChain = follow })
}

// HostLookupCount / CNAMELookupCount / LookupCount / RecordedQueries 提供零 DNS 副作用与查询序列观测。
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

// normalizeDNSHost 对齐生产 DNS 解析器与 netaddr.HasForbiddenTextChar 严格校验并规范化仿真主机名：
// 拒绝空串、非法 UTF-8/空白/控制/Unicode Cf/行段分隔符、裸根点、多尾点、前导 '.'、中间 ".."、
// 超 63B 标签、超 253B 总长、首尾 '-' 及非法标签字符，并折叠为 ASCII 小写无尾点形式。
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
