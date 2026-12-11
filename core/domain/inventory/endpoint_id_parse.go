package inventory

import (
	"strconv"
	"strings"
)

func sanitizeHostTokenForID(host string) string {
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
	collapsed := sanitizeHostTokenForID(host)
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

func deriveNodeIDFromTemplateRaw(current, oldUser, oldHost string, oldPort uint16, newUser, newHost string, newPort uint16) (string, bool) {
	if current == "" || oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := sanitizeHostTokenForID(newHost)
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

func deriveSyncedHostIDRaw(current, oldNodeID, newNodeID, oldHost string, oldPort uint16, newHost string, newPort uint16) (string, bool) {
	if current == "" {
		return "", false
	}
	if next, ok := matchHostByNodeID(current, oldNodeID, newNodeID); ok && next != current {
		return next, true
	}
	if oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := sanitizeHostTokenForID(newHost)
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

func deriveSyncedIdentityIDRaw(current, oldNodeID, newNodeID, oldUser, oldHost string, oldPort uint16, newUser, newHost string, newPort uint16) (string, bool) {
	if current == "" {
		return "", false
	}
	if next, ok := matchIdentByNodeID(current, oldNodeID, newNodeID); ok && next != current {
		return next, true
	}
	if oldUser == "" || newUser == "" || oldHost == "" || newHost == "" || oldPort == 0 || newPort == 0 {
		return "", false
	}
	hNew := sanitizeHostTokenForID(newHost)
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

func detectNodeIDEndpointMismatchRaw(id, currentUser, currentHost string, currentPort uint16) (string, bool) {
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
	if rest, ok := strings.CutPrefix(id, hTok+sep); ok {
		if p, pOK := parseLikelyPortSuffix(rest); pOK && p != currentPort {
			return hTok + sep + rest, true
		}
	}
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
