package pathalg

import (
	"net/netip"
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type pathNamespace uint8

const (
	nsInvalid pathNamespace = iota
	nsPOSIX
	nsWinDrive
	nsWinUNC
	nsWinDevice
	nsRelative
	nsUniversal
)

type matchCandidate struct {
	ns     pathNamespace
	drive  byte
	server string
	share  string
	segs   []string
}

type win32HeaderSpec struct {
	ns     pathNamespace
	drive  byte
	server string
	share  string
	rest   string
}

func extractMatchCandidates(nfcTarget string) []matchCandidate {
	var out []matchCandidate
	if strings.HasPrefix(nfcTarget, "/") {
		out = appendCandidateUnique(out, matchCandidate{
			ns:   nsPOSIX,
			segs: splitCleanAbsSegments(path.Clean(nfcTarget)),
		})
	}
	collapsed := collapseLeadingPosixForWin32(nfcTarget)
	winCands, handled := extractWin32Candidates(collapsed)
	for _, c := range winCands {
		out = appendCandidateUnique(out, c)
	}
	if !handled && strings.ContainsRune(nfcTarget, '\\') {
		out = appendBackslashFallbackCandidates(out, nfcTarget)
	}
	if len(out) == 0 {
		slashed := path.Clean(strings.ReplaceAll(nfcTarget, "\\", "/"))
		out = appendCandidateUnique(out, matchCandidate{
			ns:   nsRelative,
			segs: splitCleanRelSegments(slashed),
		})
	}
	return out
}

func appendBackslashFallbackCandidates(out []matchCandidate, nfcTarget string) []matchCandidate {
	slashed := strings.ReplaceAll(nfcTarget, "\\", "/")
	if !strings.HasPrefix(slashed, "/") {
		return out
	}
	cleaned := path.Clean(slashed)
	out = appendCandidateUnique(out, matchCandidate{
		ns:   nsPOSIX,
		segs: splitCleanAbsSegments(cleaned),
	})
	if winCands, ok := extractWin32Candidates(collapseLeadingPosixForWin32(cleaned)); ok {
		for _, c := range winCands {
			out = appendCandidateUnique(out, c)
		}
	}
	return out
}

func appendCandidateUnique(dst []matchCandidate, cand matchCandidate) []matchCandidate {
	for _, existing := range dst {
		if existing.ns == cand.ns && existing.drive == cand.drive &&
			existing.server == cand.server && existing.share == cand.share &&
			equalStringSlice(existing.segs, cand.segs) {
			return dst
		}
	}
	return append(dst, cand)
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func collapseLeadingPosixForWin32(raw string) string {
	if !strings.HasPrefix(raw, "/") || hasWin32DevicePrefix(raw) || hasTwoSepPrefix(raw) {
		return raw
	}
	cleaned := path.Clean(raw)
	if hasWin32DevicePrefix(cleaned) || hasTwoSepPrefix(cleaned) {
		return cleaned
	}
	if strings.HasPrefix(cleaned, "/?/") {
		return "//?/" + cleaned[3:]
	}
	if len(cleaned) > 1 {
		tail := cleaned[1:]
		if hasWin32DevicePrefix(tail) || hasTwoSepPrefix(tail) || hasDrivePrefix(tail) {
			return tail
		}
		if seg, after, ok := cutWin32FirstSegment(tail); ok && isPeelableNTNamespaceSeg(seg) {
			if spec := peelWin32DeviceTail(after); spec.ns == nsWinDrive || spec.ns == nsWinUNC {
				return "//?/" + tail
			}
		}
	}
	return raw
}

func extractWin32Candidates(p string) ([]matchCandidate, bool) {
	spec, ok := parseWin32HeaderSpec(p)
	if !ok {
		return nil, false
	}
	segs := canonicalWin32Segments(spec.rest)
	switch spec.ns {
	case nsWinDrive:
		return []matchCandidate{{ns: nsWinDrive, drive: spec.drive, segs: segs}}, true
	case nsWinDevice:
		return []matchCandidate{{ns: nsWinDevice, segs: segs}}, true
	case nsWinUNC:
		cands := []matchCandidate{{ns: nsWinUNC, server: spec.server, share: spec.share, segs: segs}}
		return appendLoopbackAdminDrive(cands, spec.server, spec.share, segs), true
	default:
		return nil, false
	}
}

func parseWin32HeaderSpec(p string) (win32HeaderSpec, bool) {
	if tail, ok := stripWin32DevicePrefix(p); ok {
		return peelWin32DeviceTail(tail), true
	}
	if body, ok := stripTwoSepPrefix(p); ok {
		if drive, rest, isDrive := extractDrivePrefix(body); isDrive {
			return win32HeaderSpec{ns: nsWinDrive, drive: drive, rest: rest}, true
		}
		if srv, sh, rest, isUNC := parseWin32UNCBody(body); isUNC {
			return win32HeaderSpec{ns: nsWinUNC, server: srv, share: sh, rest: rest}, true
		}
		return win32HeaderSpec{}, false
	}
	if drive, rest, ok := extractDrivePrefix(p); ok {
		return win32HeaderSpec{ns: nsWinDrive, drive: drive, rest: rest}, true
	}
	return win32HeaderSpec{}, false
}

func peelWin32DeviceTail(tail string) win32HeaderSpec {
	cur := trimLeadingSeps(tail)
	for {
		if drive, rest, ok := extractDrivePrefix(cur); ok {
			return win32HeaderSpec{ns: nsWinDrive, drive: drive, rest: rest}
		}
		seg, after, hasAfter := cutWin32FirstSegment(cur)
		if !hasAfter {
			return win32HeaderSpec{ns: nsWinDevice, rest: cur}
		}
		if seg == "." {
			cur = trimLeadingSeps(after)
			continue
		}
		if equalFoldASCII(seg, "UNC") {
			if srv, sh, rest, ok := parseWin32UNCBody(after); ok {
				return win32HeaderSpec{ns: nsWinUNC, server: srv, share: sh, rest: rest}
			}
			return win32HeaderSpec{ns: nsWinDevice, rest: cur}
		}
		if isPeelableNTNamespaceSeg(seg) {
			cur = trimLeadingSeps(after)
			continue
		}
		return win32HeaderSpec{ns: nsWinDevice, rest: cur}
	}
}

func isPeelableNTNamespaceSeg(seg string) bool {
	return seg == "??" ||
		equalFoldASCII(seg, "GLOBALROOT") ||
		equalFoldASCII(seg, "GLOBAL") ||
		equalFoldASCII(seg, "Global??") ||
		equalFoldASCII(seg, "DosDevices")
}

func cutWin32FirstSegment(s string) (seg, after string, ok bool) {
	idx := strings.IndexAny(s, `/\`)
	if idx < 0 {
		return s, "", false
	}
	return s[:idx], s[idx+1:], true
}

func trimLeadingSeps(s string) string {
	return strings.TrimLeft(s, `/\`)
}

func isPathSep(b byte) bool { return b == '/' || b == '\\' }

func countLeadingSeps(p string) int {
	n := 0
	for n < len(p) && isPathSep(p[n]) {
		n++
	}
	return n
}

func hasWin32DevicePrefix(p string) bool {
	_, ok := stripWin32DevicePrefix(p)
	return ok
}

func stripWin32DevicePrefix(p string) (string, bool) {
	n := countLeadingSeps(p)
	if n == 1 {
		if len(p) >= 4 && p[1] == '?' && p[2] == '?' && isPathSep(p[3]) {
			return p[4:], true
		}
		return "", false
	}
	if n < 2 {
		return "", false
	}
	if len(p) >= n+2 && (p[n] == '?' || p[n] == '.') && isPathSep(p[n+1]) {
		return p[n+2:], true
	}
	if len(p) >= n+3 && p[n] == '?' && p[n+1] == '?' && isPathSep(p[n+2]) {
		return p[n+3:], true
	}
	return "", false
}

func hasTwoSepPrefix(p string) bool {
	_, ok := stripTwoSepPrefix(p)
	return ok
}

func stripTwoSepPrefix(p string) (string, bool) {
	n := countLeadingSeps(p)
	if n < 2 || n >= len(p) {
		return "", false
	}
	if n == 2 || strings.ContainsRune(p[:n], '\\') {
		return p[n:], true
	}
	return "", false
}

func hasDrivePrefix(p string) bool {
	_, _, ok := extractDrivePrefix(p)
	return ok
}

func extractDrivePrefix(p string) (drive byte, rest string, ok bool) {
	s := strings.TrimLeft(p, "/")
	if len(s) < 2 || !isASCIIAlpha(s[0]) || s[1] != ':' {
		return 0, "", false
	}
	tail := s[2:]
	if tail != "" && !isPathSep(tail[0]) {
		return 0, "", false
	}
	return toUpperASCII(s[0]), tail, true
}

func parseWin32UNCBody(body string) (server, share, rest string, ok bool) {
	slashed := strings.TrimLeft(strings.ReplaceAll(body, "\\", "/"), "/")
	if slashed == "" {
		return "", "", "", false
	}
	srv, afterSrv, hasAfter := strings.Cut(slashed, "/")
	if srv == "" {
		return "", "", "", false
	}
	server = strings.TrimRight(toLowerASCII(srv), ".")
	if !hasAfter {
		return server, "", "", true
	}
	afterSrv = strings.TrimLeft(afterSrv, "/")
	if afterSrv == "" {
		return server, "", "", true
	}
	sh, tail, _ := strings.Cut(afterSrv, "/")
	return server, canonicalWin32UNCShare(sh), tail, true
}

func canonicalWin32UNCShare(raw string) string {
	s := raw
	if colon := strings.IndexByte(s, ':'); colon >= 0 {
		s = s[:colon]
	}
	s = strings.TrimRight(s, ". ")
	return toLowerASCII(s)
}

func appendLoopbackAdminDrive(cands []matchCandidate, server, share string, segs []string) []matchCandidate {
	if len(share) != 2 || !isASCIIAlpha(share[0]) || share[1] != '$' {
		return cands
	}
	drive := toUpperASCII(share[0])
	trimmed := strings.TrimRight(toLowerASCII(server), ".")
	if trimmed == "" {
		return append(cands, matchCandidate{ns: nsWinDrive, drive: drive, segs: segs})
	}
	if prefix, isIPv6Lit := strings.CutSuffix(trimmed, ".ipv6-literal.net"); isIPv6Lit {
		return appendIPv6LiteralAdminDrive(cands, prefix, drive, segs)
	}
	host, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil {
		return append(cands, matchCandidate{ns: nsWinDrive, drive: drive, segs: segs})
	}
	hs := host.String()
	if hs == "localhost" || strings.HasSuffix(hs, ".localhost") {
		return append(cands, matchCandidate{ns: nsWinDrive, drive: drive, segs: segs})
	}
	if addr, isIP := host.Addr(); isIP && addr.Unmap().IsLoopback() {
		return append(cands, matchCandidate{ns: nsWinDrive, drive: drive, segs: segs})
	}
	return cands
}

// ToLowerASCII lowercases only ASCII 'A'..'Z', avoiding Unicode folds (e.g. Kelvin U+212A -> 'k').
func ToLowerASCII(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func toLowerASCII(s string) string { return ToLowerASCII(s) }

func appendIPv6LiteralAdminDrive(cands []matchCandidate, prefix string, drive byte, segs []string) []matchCandidate {
	addrPart, zonePart, hasZone := strings.Cut(prefix, "s")
	rawIP := strings.ReplaceAll(addrPart, "-", ":")
	if hasZone {
		rawIP += "%" + zonePart
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Unmap().IsLoopback() {
		return append(cands, matchCandidate{ns: nsWinDrive, drive: drive, segs: segs})
	}
	return cands
}

// Strip NTFS ADS ':' and trailing spaces before '..' handling so '.. ' and '..:$DATA' resolve as parent traversal.
func canonicalWin32Segments(rest string) []string {
	slashed := strings.ReplaceAll(rest, "\\", "/")
	var rawSegs []string
	for seg := range strings.SplitSeq(slashed, "/") {
		if seg == "" {
			continue
		}
		if colon := strings.IndexByte(seg, ':'); colon >= 0 {
			seg = seg[:colon]
		}
		seg = strings.TrimRight(seg, " ")
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			rawSegs = append(rawSegs, "..")
			continue
		}
		seg = strings.TrimRight(seg, ". ")
		if seg == "" {
			continue
		}
		rawSegs = append(rawSegs, seg)
	}
	cleaned := path.Clean("/" + strings.Join(rawSegs, "/"))
	return splitCleanAbsSegments(cleaned)
}

func splitCleanAbsSegments(cleaned string) []string {
	if cleaned == "" || cleaned == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
}

func splitCleanRelSegments(cleaned string) []string {
	if cleaned == "" || cleaned == "." {
		return nil
	}
	return strings.Split(cleaned, "/")
}
