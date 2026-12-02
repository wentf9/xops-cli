package invgraph

import (
	"strconv"
	"strings"
)

// SanitizeHostTokenForID 将主机地址规范化为可嵌入资产 ID 的安全片段（IPv6 连续冒号折叠为单连字符）；
// 对折叠后不含连字符的单段纯数字 IPv6（如 "::1" -> "1"）补加 "ipv6-" 前缀，彻底避免与语义序号后缀（web-1/node-1）冲突；
// 全零地址 "::" 折叠为空串返回 ""，拒绝生成畸形 ID。
func SanitizeHostTokenForID(host string) string {
	if !strings.ContainsRune(host, ':') {
		return host
	}
	var b strings.Builder
	b.Grow(len(host))
	lastDash := false
	for i := range len(host) {
		ch := host[i]
		if ch == ':' || ch == '%' {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteByte(ch)
		lastDash = false
	}
	trimmed := strings.Trim(b.String(), "-")
	if trimmed == "" {
		return ""
	}
	if !strings.ContainsRune(trimmed, '-') {
		return "ipv6-" + trimmed
	}
	return trimmed
}

func hostMatchVariants(host string) []string {
	collapsed := SanitizeHostTokenForID(host)
	if !strings.ContainsRune(host, ':') {
		return []string{collapsed}
	}
	if collapsed == "" {
		return nil
	}
	direct := strings.Trim(strings.NewReplacer(":", "-", "%", "-").Replace(host), "-")
	if direct == "" || !strings.ContainsRune(direct, '-') || direct == collapsed {
		return []string{collapsed}
	}
	return []string{collapsed, direct}
}

// DeriveNodeIDFromTemplateRaw 检测当前 NodeID 是否精确匹配旧 (user, host, port) 派生模板；
// 若命中则按原分隔符与模板结构生成新候选 ID（即使与 current 相等也返回 matched=true，供 TUI 回退复用）；
// 任一规范化主机片段为空（如 "::"）时严格返回 ("", false) 防止产出畸形 ID。
func DeriveNodeIDFromTemplateRaw(current, oldUser, oldHost string, oldPort uint16, newUser, newHost string, newPort uint16) (string, bool) {
	if current == "" || oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := SanitizeHostTokenForID(newHost)
	if hNew == "" {
		return "", false
	}
	pOld := strconv.Itoa(int(oldPort))
	pNew := strconv.Itoa(int(newPort))
	for _, sep := range [2]string{"-", "_"} {
		for _, hOld := range hostMatchVariants(oldHost) {
			if hOld == "" {
				continue
			}
			if next, ok := matchNodeDerivedTemplate(current, sep, oldUser, hOld, pOld, newUser, hNew, pNew); ok {
				return next, true
			}
		}
	}
	return "", false
}

// DeriveSyncedNodeIDRaw 检测当前 NodeID 是否精确匹配旧 (user, host, port) 派生模板且新旧值不同，
// 命中时按原分隔符与模板结构生成新候选 ID；业务语义名与无位置 ID（如 node-7a3c9e1b）绝不误改。
func DeriveSyncedNodeIDRaw(current, oldUser, oldHost string, oldPort uint16, newUser, newHost string, newPort uint16) (string, bool) {
	next, ok := DeriveNodeIDFromTemplateRaw(current, oldUser, oldHost, oldPort, newUser, newHost, newPort)
	return next, ok && next != current
}

func matchNodeDerivedTemplate(cur, sep, uOld, hOld, pOld, uNew, hNew, pNew string) (string, bool) {
	switch {
	case uOld != "" && uNew != "" && cur == uOld+sep+hOld+sep+pOld:
		return uNew + sep + hNew + sep + pNew, true
	case uOld != "" && uNew != "" && cur == uOld+sep+hOld:
		return uNew + sep + hNew, true
	case cur == hOld+sep+pOld:
		return hNew + sep + pNew, true
	case cur == "node"+sep+hOld+sep+pOld:
		return "node" + sep + hNew + sep + pNew, true
	case cur == "node"+sep+hOld:
		return "node" + sep + hNew, true
	default:
		return "", false
	}
}

// DeriveSyncedHostIDRaw 检测独占 HostID 是否由旧 NodeID 或旧端点派生，命中时返回同步后的新候选 HostID。
func DeriveSyncedHostIDRaw(current, oldNodeID, newNodeID, oldHost string, oldPort uint16, newHost string, newPort uint16) (string, bool) {
	if current == "" {
		return "", false
	}
	if next, ok := matchHostByNodeID(current, oldNodeID, newNodeID); ok && next != current {
		return next, true
	}
	if oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := SanitizeHostTokenForID(newHost)
	if hNew == "" {
		return "", false
	}
	pOld, pNew := strconv.Itoa(int(oldPort)), strconv.Itoa(int(newPort))
	for _, sep := range [2]string{"-", "_"} {
		for _, hOld := range hostMatchVariants(oldHost) {
			if hOld == "" {
				continue
			}
			if next, ok := matchHostDerivedTemplate(current, sep, hOld, pOld, hNew, pNew); ok {
				return next, next != current
			}
		}
	}
	return "", false
}

func matchHostByNodeID(current, oldNodeID, newNodeID string) (string, bool) {
	if oldNodeID == "" || newNodeID == "" || oldNodeID == newNodeID {
		return "", false
	}
	for _, pfx := range [2]string{"host-", "host_"} {
		if current == pfx+oldNodeID {
			return pfx + newNodeID, true
		}
	}
	if suffix, ok := strings.CutPrefix(oldNodeID, "node-"); ok && suffix != "" && current == "host-"+suffix {
		nextSuffix := strings.TrimPrefix(newNodeID, "node-")
		if nextSuffix != "" {
			return "host-" + nextSuffix, true
		}
	}
	return "", false
}

func matchHostDerivedTemplate(cur, sep, hOld, pOld, hNew, pNew string) (string, bool) {
	switch cur {
	case hOld + sep + pOld:
		return hNew + sep + pNew, true
	case "host" + sep + hOld + sep + pOld:
		return "host" + sep + hNew + sep + pNew, true
	case "host" + sep + hOld:
		return "host" + sep + hNew, true
	default:
		return "", false
	}
}

// DeriveSyncedIdentityIDRaw 检测独占 IdentityID 是否由旧 NodeID 或旧 (user, host, port) 派生，命中时返回同步后的新候选 IdentityID。
func DeriveSyncedIdentityIDRaw(current, oldNodeID, newNodeID, oldUser, oldHost string, oldPort uint16, newUser, newHost string, newPort uint16) (string, bool) {
	if current == "" {
		return "", false
	}
	if next, ok := matchIdentByNodeID(current, oldNodeID, newNodeID); ok && next != current {
		return next, true
	}
	if oldUser == "" || newUser == "" || oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := SanitizeHostTokenForID(newHost)
	if hNew == "" {
		return "", false
	}
	pOld, pNew := strconv.Itoa(int(oldPort)), strconv.Itoa(int(newPort))
	for _, sep := range [2]string{"-", "_"} {
		for _, hOld := range hostMatchVariants(oldHost) {
			if hOld == "" {
				continue
			}
			if next, ok := matchIdentDerivedTemplate(current, sep, oldUser, hOld, pOld, newUser, hNew, pNew); ok {
				return next, next != current
			}
		}
	}
	return "", false
}

func matchIdentByNodeID(current, oldNodeID, newNodeID string) (string, bool) {
	if oldNodeID == "" || newNodeID == "" || oldNodeID == newNodeID {
		return "", false
	}
	switch current {
	case "id-" + oldNodeID:
		return "id-" + newNodeID, true
	case "id_" + oldNodeID:
		return "id_" + newNodeID, true
	case "ident-" + oldNodeID:
		return "ident-" + newNodeID, true
	case "ident_" + oldNodeID:
		return "ident_" + newNodeID, true
	case "node-" + oldNodeID + "-identity":
		return "node-" + newNodeID + "-identity", true
	default:
		if suffix, ok := strings.CutPrefix(oldNodeID, "node-"); ok && suffix != "" && current == "id-"+suffix {
			nextSuffix := strings.TrimPrefix(newNodeID, "node-")
			if nextSuffix != "" {
				return "id-" + nextSuffix, true
			}
		}
		return "", false
	}
}

func matchIdentDerivedTemplate(cur, sep, uOld, hOld, pOld, uNew, hNew, pNew string) (string, bool) {
	switch cur {
	case uOld + sep + hOld + sep + pOld:
		return uNew + sep + hNew + sep + pNew, true
	case uOld + sep + hOld:
		return uNew + sep + hNew, true
	default:
		return "", false
	}
}

// DetectNodeIDEndpointMismatchRaw 采用高置信度保守规则检测 NodeID 是否与当前 (user, host, port) 脱节（零语义名误报）：
//   - 规则 A：ID 嵌入严格 IPv4 且与 currentHost 不符，或紧邻当前 IPv4 后的端口后缀（20..65535）与 currentPort 不符（保留原分隔符）；
//   - 规则 B：仅对合格主机令牌（IPv4、多段 IPv6 或含 '.' 的 FQDN，严禁单标签短词如 app/prod）检测显式端口后缀的派生形态
//     [<prefix><sep>]<qualifiedHost><sep><portPart>：端口失配报端口，端口匹配且 <prefix> 为非通用前缀且不等于 currentUser 报旧用户名。
func DetectNodeIDEndpointMismatchRaw(id, currentUser, currentHost string, currentPort uint16) (string, bool) {
	if id == "" || currentHost == "" || currentPort == 0 {
		return "", false
	}
	if tok, ok := detectEmbeddedIPv4OrPortMismatch(id, currentHost, currentPort); ok {
		return tok, true
	}
	return detectDerivedHostOrUserMismatch(id, currentUser, currentHost, currentPort)
}

func detectEmbeddedIPv4OrPortMismatch(id, currentHost string, currentPort uint16) (string, bool) {
	parts, seps := splitIDSegmentsWithSeps(id)
	for i, seg := range parts {
		if !isStrictCanonicalIPv4(seg) {
			continue
		}
		if seg != currentHost {
			return seg, true
		}
		if i+1 < len(parts) {
			if p, ok := parseLikelyPortSuffix(parts[i+1]); ok && p != currentPort {
				return seg + string(seps[i]) + parts[i+1], true
			}
		}
	}
	return "", false
}

func detectDerivedHostOrUserMismatch(id, currentUser, currentHost string, currentPort uint16) (string, bool) {
	pStr := strconv.Itoa(int(currentPort))
	for _, sep := range [2]string{"-", "_"} {
		for _, hTok := range hostMatchVariants(currentHost) {
			if !isQualifiedMismatchHostToken(currentHost, hTok) {
				continue
			}
			if tok, ok := checkDerivedHostSegmentMismatch(id, sep, currentUser, hTok, currentPort, pStr); ok {
				return tok, true
			}
		}
	}
	return "", false
}

func isQualifiedMismatchHostToken(currentHost, hTok string) bool {
	if hTok == "" {
		return false
	}
	return strings.ContainsRune(currentHost, '.') || strings.ContainsRune(currentHost, ':')
}

func checkDerivedHostSegmentMismatch(id, sep, currentUser, hTok string, currentPort uint16, pStr string) (string, bool) {
	// 1. 无前缀形态：<hTok><sep><oldPort>（仅当 rest 为合法端口时判定，不阻断后续重复主机片段如 app.local-app.local-22）。
	if rest, ok := strings.CutPrefix(id, hTok+sep); ok {
		if p, pOK := parseLikelyPortSuffix(rest); pOK && p != currentPort {
			return hTok + sep + rest, true
		}
	}
	// 2. 带前缀显式端口形态：<prefix><sep><hTok><sep><portPart>（使用 LastIndex 覆盖重复主机词元，且仅带显式端口段时检测旧用户名，杜绝 prod-10.0.0.1 / prod-api.example.com 误报）。
	idx := strings.LastIndex(id, sep+hTok+sep)
	if idx <= 0 {
		return "", false
	}
	prefix := id[:idx]
	portPart := id[idx+len(sep)+len(hTok)+len(sep):]
	if p, pOK := parseLikelyPortSuffix(portPart); pOK && p != currentPort {
		return hTok + sep + portPart, true
	}
	if portPart == pStr && currentUser != "" && prefix != currentUser && !isGenericDerivedNodePrefix(prefix) && !strings.ContainsAny(prefix, "-_") {
		return prefix, true
	}
	return "", false
}

func isGenericDerivedNodePrefix(prefix string) bool {
	switch prefix {
	case "node", "host", "id", "ident", "ssh":
		return true
	default:
		return false
	}
}

func splitIDSegmentsWithSeps(id string) ([]string, []byte) {
	var parts []string
	var seps []byte
	start := 0
	for i := range len(id) {
		if id[i] == '-' || id[i] == '_' {
			if i > start {
				parts = append(parts, id[start:i])
				seps = append(seps, id[i])
			}
			start = i + 1
		}
	}
	if start < len(id) {
		parts = append(parts, id[start:])
	}
	return parts, seps
}

func isStrictCanonicalIPv4(seg string) bool {
	if len(seg) < 7 || len(seg) > 15 {
		return false
	}
	octets := 0
	for part := range strings.SplitSeq(seg, ".") {
		octets++
		if octets > 4 || len(part) == 0 || len(part) > 3 || (len(part) > 1 && part[0] == '0') {
			return false
		}
		val, ok := parsePureASCIIUint(part)
		if !ok || val > 255 {
			return false
		}
	}
	return octets == 4
}

func parseLikelyPortSuffix(seg string) (uint16, bool) {
	if len(seg) < 2 || len(seg) > 5 || seg[0] == '0' {
		return 0, false
	}
	n, ok := parsePureASCIIUint(seg)
	if !ok || n < 20 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func parsePureASCIIUint(seg string) (int, bool) {
	if seg == "" {
		return 0, false
	}
	n := 0
	for i := range len(seg) {
		b := seg[i]
		if b < '0' || b > '9' {
			return 0, false
		}
		n = n*10 + int(b-'0')
	}
	return n, true
}
