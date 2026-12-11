package resolver

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	maxSynthHostSegLen = 52
	maxSynthUserSegLen = 24
	synthHashHexLen    = 8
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
		return buildAdHocUserSynthID(user, host, port, opts.forceHostHash)
	}
	if !opts.forcePort && !opts.forceHostHash && port == 22 {
		if nid, err := inventory.ParseNodeID(rawID); err == nil {
			return nid, nil
		}
	}
	return buildAdHocPortSynthID(host, port, opts.forceHostHash)
}

func buildAdHocPortSynthID(host string, port uint16, forceHash bool) (inventory.NodeID, error) {
	sanHost, lossy := sanitizeNodeIDSegment(host, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	base := "adhoc-" + sanHost + "-" + portStr
	if lossy || forceHash || len(base) > 118 {
		base += "-" + shortSynthHash(host+"\x00"+portStr)
	}
	return inventory.ParseNodeID(base)
}

func buildAdHocUserSynthID(user, host string, port uint16, forceHash bool) (inventory.NodeID, error) {
	sanHost, hLossy := sanitizeNodeIDSegment(host, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	sanUser, uLossy := sanitizeNodeIDSegment(user, maxSynthUserSegLen)
	var b strings.Builder
	b.WriteString("adhoc")
	if sanUser != "" {
		b.WriteByte('-')
		b.WriteString(sanUser)
	}
	b.WriteByte('-')
	b.WriteString(sanHost)
	b.WriteByte('-')
	b.WriteString(portStr)
	if uLossy || hLossy || forceHash || b.Len() > 118 {
		b.WriteByte('-')
		b.WriteString(shortSynthHash(user + "\x00" + host + "\x00" + portStr))
	}
	return inventory.ParseNodeID(b.String())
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
