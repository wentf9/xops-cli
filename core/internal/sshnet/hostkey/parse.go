package hostkey

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"io"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

type entryMarker uint8

const (
	markerRegular entryMarker = iota
	markerRevoked
	markerCertAuthority
)

type parsedEntry struct {
	marker       entryMarker
	hostField    string
	isHashed     bool
	hashedSalt   []byte
	hashedDigest []byte
	algorithm    string
	wireBlob     []byte
	fingerprint  inventory.KeyFingerprint
}

// parseKnownHostsSnapshot 对齐 OpenSSH 容错跳过空行、注释与畸形行，绝不凭残缺行授信。
func parseKnownHostsSnapshot(raw []byte) []parsedEntry {
	if len(raw) == 0 {
		return nil
	}
	var out []parsedEntry
	for line := range strings.SplitSeq(string(raw), "\n") {
		if entry, err := parseKnownHostsLine(line); err == nil {
			out = append(out, entry)
		}
	}
	return out
}

func parseKnownHostsLine(rawLine string) (parsedEntry, error) {
	line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
	if line == "" || line[0] == '#' {
		return parsedEntry{}, io.EOF
	}
	marker, rest, ok := cutEntryMarker(line)
	if !ok {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonBadMarker)))
	}
	hostField, rest, ok := cutSpaceField(rest)
	if !ok {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonMissingHost)))
	}
	algo, rest, ok := cutSpaceField(rest)
	if !ok {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonMissingAlg)))
	}
	keyB64, _, ok := cutSpaceField(rest)
	if !ok {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonMissingKey)))
	}
	blob, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(blob) == 0 {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonBadKeyBase64)))
	}
	blobType, ok := wireBlobKeyType(blob)
	if !ok || blobType != algo || (marker != markerRevoked && IsHostCertificateAlgorithm(algo)) {
		return parsedEntry{}, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonBadKeyBase64)))
	}
	entry := parsedEntry{
		marker:      marker,
		hostField:   hostField,
		algorithm:   algo,
		wireBlob:    blob,
		fingerprint: inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob)),
	}
	if strings.HasPrefix(hostField, "|1|") {
		salt, digest, hErr := decodeHashedHostField(hostField)
		if hErr != nil {
			return parsedEntry{}, hErr
		}
		entry.isHashed = true
		entry.hashedSalt = salt
		entry.hashedDigest = digest
	}
	return entry, nil
}

func decodeHashedHostField(field string) (salt, digest []byte, err error) {
	rest := strings.TrimPrefix(field, "|1|")
	saltB64, hashB64, ok := strings.Cut(rest, "|")
	if !ok || saltB64 == "" || hashB64 == "" || strings.ContainsRune(hashB64, '|') {
		return nil, nil, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonMalformedHash)))
	}
	salt, err = base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) == 0 {
		return nil, nil, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonBadHashSalt)))
	}
	digest, err = base64.StdEncoding.DecodeString(hashB64)
	if err != nil || len(digest) != sha1.Size {
		return nil, nil, domi18n.E(domi18n.KeyHostKeyLineMalformed, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyHostKeyReasonBadHashDigest)))
	}
	return salt, digest, nil
}

func cutEntryMarker(line string) (entryMarker, string, bool) {
	if line[0] != '@' {
		return markerRegular, line, true
	}
	token, rest, ok := cutSpaceField(line)
	if !ok || rest == "" {
		return markerRegular, "", false
	}
	switch token {
	case "@revoked":
		return markerRevoked, rest, true
	case "@cert-authority":
		return markerCertAuthority, rest, true
	default:
		return markerRegular, "", false
	}
}

func cutSpaceField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, "", true
	}
	return s[:idx], strings.TrimLeft(s[idx+1:], " \t"), true
}

func (e parsedEntry) matchesEndpoint(ep netaddr.Endpoint) bool {
	if !ep.IsValid() || e.hostField == "" {
		return false
	}
	candidates := endpointMatchCandidates(ep)
	if e.isHashed {
		return matchHashedHostEntry(e.hashedSalt, e.hashedDigest, candidates)
	}
	return matchPatternHostList(e.hostField, candidates)
}

func endpointMatchCandidates(ep netaddr.Endpoint) []string {
	primary := ep.KnownHostsKey()
	if ep.Port() == netaddr.DefaultSSHPort {
		return []string{primary, "[" + ep.Host().String() + "]:22"}
	}
	return []string{primary}
}

func matchHashedHostEntry(salt, want []byte, candidates []string) bool {
	if len(salt) == 0 || len(want) != sha1.Size {
		return false
	}
	for _, cand := range candidates {
		if subtle.ConstantTimeCompare(computeHostHMACSHA1(salt, cand), want) == 1 {
			return true
		}
	}
	return false
}

func computeHostHMACSHA1(salt []byte, candidate string) []byte {
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(candidate))
	return mac.Sum(nil)
}

type patternMatchVerdict uint8

const (
	patternMatchNone patternMatchVerdict = iota
	patternMatchPositive
	patternMatchNegated
)

// matchPatternHostList evaluates the comma-separated pattern list per candidate using OpenSSH 3-valued semantics:
// if the primary candidate matches (+1) or is explicitly negated (-1), that verdict is authoritative;
// only when the primary yields no match (0) do we fall back to the port-22 bracketed alias "[host]:22".
func matchPatternHostList(field string, candidates []string) bool {
	for _, cand := range candidates {
		switch evalPatternListSingle(field, cand) {
		case patternMatchPositive:
			return true
		case patternMatchNegated:
			return false
		}
	}
	return false
}

func evalPatternListSingle(field, candidate string) patternMatchVerdict {
	lowCand := toLowerASCII(candidate)
	matchedPositive := false
	for pat := range strings.SplitSeq(field, ",") {
		if pat == "" {
			continue
		}
		if neg, isNeg := strings.CutPrefix(pat, "!"); isNeg {
			if matchWildcard(toLowerASCII(neg), lowCand) {
				return patternMatchNegated
			}
			continue
		}
		if matchWildcard(toLowerASCII(pat), lowCand) {
			matchedPositive = true
		}
	}
	if matchedPositive {
		return patternMatchPositive
	}
	return patternMatchNone
}

func toLowerASCII(s string) string {
	hasUpper := false
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	buf := make([]byte, len(s))
	for i := range len(s) {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		buf[i] = b
	}
	return string(buf)
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func wireBlobKeyType(blob []byte) (string, bool) {
	if len(blob) < 6 {
		return "", false
	}
	n := binary.BigEndian.Uint32(blob[:4])
	if n == 0 || uint64(4)+uint64(n) >= uint64(len(blob)) {
		return "", false
	}
	for _, b := range blob[4 : 4+n] {
		if b <= 0x20 || b >= 0x7f {
			return "", false
		}
	}
	return string(blob[4 : 4+n]), true
}

func matchWildcard(pattern, text string) bool {
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(text) {
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			starIdx = pi
			matchIdx = ti
			pi++
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == text[ti]):
			pi++
			ti++
		case starIdx >= 0:
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func formatHostField(ep netaddr.Endpoint, hashHost bool, entropy io.Reader) (string, error) {
	key := ep.KnownHostsKey()
	if !hashHost {
		return key, nil
	}
	if entropy == nil {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Entropy"))
	}
	var salt [sshHashSaltBytes]byte
	if _, err := io.ReadFull(entropy, salt[:]); err != nil {
		return "", domi18n.WrapSentinel(ports.ErrEntropyShortRead, err)
	}
	mac := hmac.New(sha1.New, salt[:])
	_, _ = mac.Write([]byte(key))
	sum := mac.Sum(nil)
	return "|1|" + base64.StdEncoding.EncodeToString(salt[:]) + "|" + base64.StdEncoding.EncodeToString(sum), nil
}

func formatKnownHostsRecord(hostField string, key ports.PublicKeyInfo) string {
	b64 := base64.StdEncoding.EncodeToString(key.WireBlob())
	comment := strings.TrimSpace(key.Comment())
	if comment == "" {
		return hostField + " " + key.Algorithm() + " " + b64
	}
	return hostField + " " + key.Algorithm() + " " + b64 + " " + comment
}

func keyBlobEqual(a, b []byte) bool {
	return len(a) > 0 && len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
