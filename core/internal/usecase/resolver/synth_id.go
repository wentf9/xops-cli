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

// SynthesizeTargetNodeID 为批量/Playbook/SCP 目标构造确定性合法且满足 128 字节约束的 inventory.NodeID：
//   - 持久化托管资产（OriginManaged / OriginOpenSSHDerived）严格保留真实规范 NodeID，绝不退化为 adhoc-* 绕过护栏与排除规则；
//   - 非持久化目标（OriginOpenSSHVirtual / OriginAdHoc）结合末跳用户名、主机与端口生成无碰撞标识；
//     仅当默认端口 22 且 rawID 本身合法、无用户/端点歧义时尽量保留可读性，非 22 端口、显式多用户或超长/有损清洗时附加端口或确定性哈希。
func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return synthesizeTargetNodeIDWithOpts(rawID, kind, connPlan, synthIDOptions{})
}

// SynthesizeTargetNodeIDWithUser 显式包含用户名段，防止同一批量任务中 alice@host 与 bob@host 发生 NodeID 碰撞。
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
	return synthesizeNonPersistedNodeIDWithOpts(rawID, kind, user, ep.Host().String(), ep.Port(), opts)
}

func synthesizeNonPersistedNodeIDWithOpts(rawID string, kind option.OriginKind, user, host string, port uint16, opts synthIDOptions) (inventory.NodeID, error) {
	if opts.forceUser {
		return buildQualifiedSynthID(rawID, kind, user, host, port, true, opts.forcePort, opts.forceHostHash)
	}
	if kind == option.OriginOpenSSHVirtual {
		if !opts.forcePort && !opts.forceHostHash && port == 22 {
			if nid, err := inventory.ParseNodeID(rawID); err == nil {
				return nid, nil
			}
		}
		return buildQualifiedSynthID(rawID, kind, "", host, port, false, true, opts.forceHostHash)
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

func buildQualifiedSynthID(rawID string, kind option.OriginKind, user, host string, port uint16, includeUser, includePort, forceHash bool) (inventory.NodeID, error) {
	prefix, targetSeg := "adhoc", host
	if kind == option.OriginOpenSSHVirtual {
		prefix = "ssh"
		if strings.TrimSpace(rawID) != "" {
			targetSeg = rawID
		}
	}
	sanHost, hLossy := sanitizeNodeIDSegment(targetSeg, maxSynthHostSegLen)
	portStr := strconv.Itoa(int(port))
	var sanUser string
	var uLossy bool
	if includeUser {
		sanUser, uLossy = sanitizeNodeIDSegment(user, maxSynthUserSegLen)
	}
	var b strings.Builder
	b.WriteString(prefix)
	if sanUser != "" {
		b.WriteByte('-')
		b.WriteString(sanUser)
	}
	b.WriteByte('-')
	b.WriteString(sanHost)
	if kind != option.OriginOpenSSHVirtual || port != 22 || includePort {
		b.WriteByte('-')
		b.WriteString(portStr)
	}
	if uLossy || hLossy || forceHash || b.Len() > 118 {
		b.WriteByte('-')
		b.WriteString(shortSynthHash(user + "\x00" + targetSeg + "\x00" + host + "\x00" + portStr))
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

// normalizeNodeIDByte 将大写 ASCII 折叠为小写并标示有损转换（changed=true），
// 确保大小写敏感的 POSIX 用户名（如 Alice 与 alice）在合成 NodeID 时必带确定性防碰撞哈希。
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
