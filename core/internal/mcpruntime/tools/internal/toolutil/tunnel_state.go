package toolutil

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

// MCP tunnel 工具幂等表与 TTL 常量（ADR-020）。
const (
	MaxTunnelRequestIDLen = 128
	MaxTunnelIdemEntries  = 256
	MinTunnelTTLSeconds   = 1
	MaxTunnelTTLSeconds   = 86400
)

// TunnelKindForward / TunnelKindMux 标识 tunnel list 与内部元信息中的隧道类别。
const (
	TunnelKindForward = "forward"
	TunnelKindMux     = "mux"
)

// ValidateTunnelRequestID 校验可选 request_id（空表示不启用幂等；非空限 <=128 字符、无首尾空白且无控制字符）。
func ValidateTunnelRequestID(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > MaxTunnelRequestIDLen || strings.TrimSpace(raw) != raw {
		return "", domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "request_id"))
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "request_id"))
		}
	}
	return raw, nil
}

// ValidateTunnelTTL 校验可选 ttl_seconds（范围 1..86400；启用时要求 Registry 已注入 Clock）。
func ValidateTunnelTTL(opt algebraic.Option[uint64], hasClock bool) (uint64, error) {
	v, ok := opt.Get()
	if !ok {
		return 0, nil
	}
	if v < MinTunnelTTLSeconds || v > MaxTunnelTTLSeconds {
		return 0, domi18n.EF(
			protocol.ErrInvalidParams, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "ttl_seconds"),
			domi18n.Uint64("value", v),
			domi18n.Uint64("min", MinTunnelTTLSeconds),
			domi18n.Uint64("max", MaxTunnelTTLSeconds),
		)
	}
	if !hasClock {
		return 0, domi18n.E(domi18n.KeyMCPTunnelTTLClockMissing)
	}
	return v, nil
}

// ComputeForwardSpecDigest 确定性绑定 start_forward 全部 5 个维度：
// target + PlanDigest + ForwardSpec + BindOptions + ttl_seconds。
func ComputeForwardSpecDigest(
	target string,
	planDig plan.PlanDigest,
	spec ports.ForwardSpec,
	bindOpts ports.ForwardBindOptions,
	ttlSec uint64,
) (string, error) {
	specJSON, err := protocol.MarshalCanonical(spec)
	if err != nil {
		return "", err
	}
	bindJSON, err := protocol.MarshalCanonical(bindOpts)
	if err != nil {
		return "", err
	}
	return hashCanonicalParts(
		TunnelKindForward,
		strings.TrimSpace(target),
		planDig.String(),
		string(specJSON),
		string(bindJSON),
		strconv.FormatUint(ttlSec, 10),
	), nil
}

// ComputeMuxSpecDigest 确定性绑定 start_mux 全部关键维度：
// target + PlanDigest + ControlPath/Master/Persist + EffectivePolicy + ttl_seconds。
func ComputeMuxSpecDigest(
	target string,
	planDig plan.PlanDigest,
	socketPath, ctrlMaster, ctrlPersist string,
	pol option.EffectivePolicy,
	ttlSec uint64,
) string {
	cp := pol.Control()
	return hashCanonicalParts(
		TunnelKindMux,
		strings.TrimSpace(target),
		planDig.String(),
		strings.TrimSpace(socketPath),
		strings.TrimSpace(ctrlMaster),
		strings.TrimSpace(ctrlPersist),
		cp.EffectiveMaster().String(),
		cp.EffectivePersist().String(),
		cp.Path().String(),
		strconv.FormatUint(ttlSec, 10),
	)
}

func hashCanonicalParts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(p))))
		_, _ = h.Write([]byte{':'})
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TunnelListItem 描述 tunnel action:"list" 返回的单条活跃转发或复用句柄快照。
type TunnelListItem struct {
	Kind           string             `json:"kind"`
	HandleToken    string             `json:"handle_token"`
	Target         string             `json:"target"`
	Spec           *ports.ForwardSpec `json:"spec,omitzero"`
	BoundAddr      string             `json:"bound_addr,omitzero"`
	SocketPath     string             `json:"socket_path,omitzero"`
	ReusedExisting bool               `json:"reused_existing,omitzero"`
	CreatedAt      string             `json:"created_at,omitzero"`
	ExpiresAt      string             `json:"expires_at,omitzero"`
	RequestID      string             `json:"request_id,omitzero"`
}

// SortTunnelListItems 对活跃隧道列表执行确定性字典序排序（kind -> handle_token -> target）。
func SortTunnelListItems(items []TunnelListItem) {
	slices.SortFunc(items, func(a, b TunnelListItem) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.HandleToken, b.HandleToken); c != 0 {
			return c
		}
		return cmp.Compare(a.Target, b.Target)
	})
}
