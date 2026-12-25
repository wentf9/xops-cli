package resolver

import (
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	maxSynthHostSegLen = 52
	maxSynthUserSegLen = 24
	synthHashHexLen    = 8
	maxSynthIDLen      = 128
	maxSynthUnhashed   = maxSynthIDLen - 2 - synthHashHexLen
)

type synthIDOptions struct {
	forceUser     bool
	forcePort     bool
	forceHostHash bool
}

func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return synthesizeTargetNodeIDWithOpts(rawID, kind, connPlan, synthIDOptions{})
}

func SynthesizeTargetNodeIDWithUser(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan, forceUser bool) (inventory.NodeID, error) {
	return synthesizeTargetNodeIDWithOpts(rawID, kind, connPlan, synthIDOptions{forceUser: forceUser})
}

func synthesizeTargetNodeIDWithOpts(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan, opts synthIDOptions) (inventory.NodeID, error) {
	if kind.IsPersistedInventory() {
		return inventory.ParseNodeID(rawID)
	}
	hops := connPlan.Hops().Slice()
	if len(hops) == 0 {
		return inventory.ParseNodeID(rawID)
	}
	lastHop := hops[len(hops)-1]
	ep := lastHop.Endpoint()
	user := lastHop.Username().String()
	return synthesizeNonPersistedNodeIDWithOpts(rawID, user, ep.Host().String(), ep.Port(), opts)
}

func synthesizeNonPersistedNodeIDWithOpts(rawID, user, host string, port uint16, opts synthIDOptions) (inventory.NodeID, error) {
	if opts.forceUser {
		return buildAdHocUserSynthID(user, host, port)
	}
	if !opts.forcePort && !opts.forceHostHash && port == 22 && !hasAdHocSynthPrefix(rawID) {
		if nid, err := inventory.ParseNodeID(rawID); err == nil {
			return nid, nil
		}
	}
	return buildAdHocPortSynthID(host, port, opts.forceHostHash)
}

func synthesizeNonPersistedDisambiguated(
	s ResolvedTargetSummary,
	opts synthIDOptions,
	reservedManaged map[string]bool,
) (inventory.NodeID, error) {
	nid, err := synthesizeTargetNodeIDWithOpts(s.NodeLabel, s.OriginKind, s.Plan, opts)
	if err != nil || !reservedManaged[nid.String()] {
		return nid, err
	}
	if !opts.forceHostHash {
		opts.forceHostHash = true
		nid, err = synthesizeTargetNodeIDWithOpts(s.NodeLabel, s.OriginKind, s.Plan, opts)
		if err != nil || !reservedManaged[nid.String()] {
			return nid, err
		}
	}
	return buildSaltedDisambiguatedSynthID(s, opts.forceUser, reservedManaged)
}

func buildSaltedDisambiguatedSynthID(s ResolvedTargetSummary, forceUser bool, reservedManaged map[string]bool) (inventory.NodeID, error) {
	user, host, port := extractSynthEndpointParts(s)
	sanHost, _ := sanitizeNodeIDSegment(host, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	var prefix, preimage, tag string
	if forceUser {
		sanUser, _ := sanitizeNodeIDSegment(user, maxSynthUserSegLen)
		prefix = "adhoc-" + sanUser + "-" + sanHost + "-" + portStr
		preimage = encodeUserSynthPreimage(user, host, portStr)
		tag = "-u"
	} else {
		prefix = "adhoc-" + sanHost + "-" + portStr
		preimage = encodePortSynthPreimage(host, portStr)
		tag = "-p"
	}
	maxAttempts := len(reservedManaged) + 16
	for salt := 1; salt <= maxAttempts; salt++ {
		cand := prefix + tag + shortSynthHash(preimage+":salt:"+strconv.Itoa(salt))
		if reservedManaged[cand] {
			continue
		}
		return inventory.ParseNodeID(cand)
	}
	var zero inventory.NodeID
	return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoDupTargetNode, domi18n.BoundStr("node", s.NodeLabel))
}

func extractSynthEndpointParts(s ResolvedTargetSummary) (user, host string, port uint16) {
	hops := s.Plan.Hops().Slice()
	if len(hops) == 0 {
		return "", s.NodeLabel, 0
	}
	lastHop := hops[len(hops)-1]
	ep := lastHop.Endpoint()
	return lastHop.Username().String(), ep.Host().String(), ep.Port()
}

func hasAdHocSynthPrefix(rawID string) bool {
	const pfx = "adhoc-"
	return len(rawID) >= len(pfx) && netaddr.EqualFoldASCII(rawID[:len(pfx)], pfx)
}

func encodePortSynthPreimage(host, portStr string) string {
	return "p:" + strconv.Itoa(len(host)) + ":" + host + ":" + portStr
}

func encodeUserSynthPreimage(user, host, portStr string) string {
	return "u:" + strconv.Itoa(len(user)) + ":" + user + ":" + strconv.Itoa(len(host)) + ":" + host + ":" + portStr
}

func buildAdHocPortSynthID(host string, port uint16, forceHash bool) (inventory.NodeID, error) {
	sanHost, lossy := sanitizeNodeIDSegment(host, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	base := "adhoc-" + sanHost + "-" + portStr
	if lossy || forceHash || len(base) > maxSynthUnhashed {
		base += "-p" + shortSynthHash(encodePortSynthPreimage(host, portStr))
	}
	return inventory.ParseNodeID(base)
}

func buildAdHocUserSynthID(user, host string, port uint16) (inventory.NodeID, error) {
	sanHost, _ := sanitizeNodeIDSegment(host, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	sanUser, _ := sanitizeNodeIDSegment(user, maxSynthUserSegLen)
	base := "adhoc-" + sanUser + "-" + sanHost + "-" + portStr + "-u" + shortSynthHash(encodeUserSynthPreimage(user, host, portStr))
	return inventory.ParseNodeID(base)
}

func sanitizeNodeIDSegment(raw string, maxLen int) (string, bool) {
	buf := make([]byte, 0, min(len(raw), maxLen))
	lossy := false
	prevDot := false
	for i := 0; i < len(raw); i++ {
		c, changed := normalizeNodeIDByte(raw[i])
		lossy = lossy || changed
		if c == '.' && prevDot {
			lossy = true
			continue
		}
		prevDot = (c == '.')
		if len(buf) >= maxLen {
			lossy = true
			continue
		}
		buf = append(buf, c)
	}
	orig := string(buf)
	s := strings.Trim(orig, ".-")
	lossy = lossy || s != orig
	if s == "" {
		return "h", true
	}
	return s, lossy
}

func normalizeNodeIDByte(c byte) (byte, bool) {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A'), true
	}
	if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
		return c, false
	}
	return '_', true
}

func shortSynthHash(payload string) string {
	dig := strings.TrimPrefix(security.DigestBytes([]byte(payload)).String(), "sha256:")
	if len(dig) >= synthHashHexLen {
		return dig[:synthHashHexLen]
	}
	return dig
}
