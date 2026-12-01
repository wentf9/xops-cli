// Package toolutil 提供 core/internal/mcpruntime/tools 的无状态参数解析、规范化、
// 有界输出采集、句柄映射与领域请求编译辅助函数。
//
// 本包属 LayerCoreMCPRuntime 无环内部子包，物理禁止引用 ports.OperatorReadFS、core/osfs、pool 与 sshnet。
package toolutil

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

// MCP 工具默认与硬上限输出缓冲容量常量。
const (
	DefaultMaxExecOutBytes = 1 << 20 // 1 MiB MCP 响应单次命令输出上限
	MaxExecOutBytesCap     = 8 << 20 // 8 MiB 单次响应硬上限
)

// ZeroVal 返回任意类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// DecodeToolArgs 严格解码工具 JSON 参数，拒绝空输入与未知字段。
func DecodeToolArgs[T any](raw jsontext.Value) (T, error) {
	var out T
	if err := protocol.UnmarshalStrict([]byte(raw), &out); err != nil {
		return ZeroVal[T](), err
	}
	return out, nil
}

// ParseOptionalRevision 解析可选乐观锁修订版本号。
func ParseOptionalRevision(raw string) (algebraic.Option[ports.Revision], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[ports.Revision](), nil
	}
	rev, err := ports.ParseRevision(raw)
	if err != nil {
		return algebraic.None[ports.Revision](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "expected_revision"))
	}
	return algebraic.Some(rev), nil
}

// ParseOptionalPerm 解析并校验可选八进制文件权限位（0001..0777）。
func ParseOptionalPerm(opt algebraic.Option[uint32]) (algebraic.Option[fs.FileMode], error) {
	v, ok := opt.Get()
	if !ok {
		return algebraic.None[fs.FileMode](), nil
	}
	if v == 0 || v > 0o777 {
		return algebraic.None[fs.FileMode](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", strconv.FormatUint(uint64(v), 8)))
	}
	return algebraic.Some(fs.FileMode(v)), nil
}

// DecodeBase64Strict 严格按标准 Base64 规则解码字节切片。
func DecodeBase64Strict(raw string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonBase64DecodeFailed)
	}
	return b, nil
}

// DecodeTextOrBase64 校验互斥的文本与 Base64 入参并返回对应原始载荷字节。
func DecodeTextOrBase64(text algebraic.Option[string], b64 algebraic.Option[string]) ([]byte, error) {
	tVal, hasT := text.Get()
	bVal, hasB := b64.Get()
	if hasT == hasB {
		return nil, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "text, base64"))
	}
	if hasB {
		return DecodeBase64Strict(bVal)
	}
	return []byte(tVal), nil
}

// ParseRemotePathParam 解析远端 POSIX 路径参数并在失败时绑定参数名。
func ParseRemotePathParam(name, raw string) (pathalg.RemotePath, error) {
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.BoundStr("field", name))
	}
	return p, nil
}

// ParseOptionalDigest 解析可选预期 SHA-256 摘要参数。
func ParseOptionalDigest(raw string) (algebraic.Option[security.Digest], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[security.Digest](), nil
	}
	d, err := security.ParseDigest(raw)
	if err != nil {
		return algebraic.None[security.Digest](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "expected_digest"))
	}
	return algebraic.Some(d), nil
}

// ParseOptionalOpID 解析可选传输任务操作标识。
func ParseOptionalOpID(raw string) (algebraic.Option[security.OperationID], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[security.OperationID](), nil
	}
	id, err := security.ParseOperationID(raw)
	if err != nil {
		return algebraic.None[security.OperationID](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "transfer_id"))
	}
	return algebraic.Some(id), nil
}

// OptionalStringReader 在字符串非空时返回对应的 strings.Reader，空串返回 nil。
func OptionalStringReader(s string) io.Reader {
	if s == "" {
		return nil
	}
	return strings.NewReader(s)
}

// ValidateApprovalAndRisk 统一校验可选风险等级并解码两步审批回执。
func ValidateApprovalAndRisk(
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[protocol.ApprovalSubmissionDTO],
) (algebraic.Option[security.RiskLevel], algebraic.Option[gate.ApprovalSubmission], error) {
	if rv, ok := risk.Get(); ok && !rv.IsValid() {
		return algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "risk"))
	}
	sub, err := protocol.DecodeApprovalSubmission(approval)
	if err != nil {
		return algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), err
	}
	return risk, sub, nil
}

// DecodeOptionalHandle 从原始 JSON 片段严格解码可选受管世代句柄。
func DecodeOptionalHandle[K plan.HandleKind](raw jsontext.Value) (algebraic.Option[plan.ManagedHandle[K]], error) {
	if len(raw) == 0 {
		return algebraic.None[plan.ManagedHandle[K]](), nil
	}
	var h plan.ManagedHandle[K]
	if err := protocol.UnmarshalStrict([]byte(raw), &h); err != nil {
		return algebraic.None[plan.ManagedHandle[K]](), err
	}
	return algebraic.Some(h), nil
}

// SnapshotMapValues 复制映射当前全部值切片供无锁清理遍历使用。
func SnapshotMapValues[V any](m map[string]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// StoreHandleMap 在有界容量内登记受管句柄并返回对应句柄令牌字符串。
func StoreHandleMap[K plan.HandleKind](m map[string]plan.ManagedHandle[K], maxCap int, h plan.ManagedHandle[K]) string {
	tok, _, _ := StoreHandleMapWithEvict(m, maxCap, h)
	return tok
}

// StoreHandleMapWithEvict 在有界容量内登记受管句柄，并返回句柄令牌及若发生淘汰时被淘汰的旧键（供调用方清理关联 TTL/元数据）。
func StoreHandleMapWithEvict[K plan.HandleKind](m map[string]plan.ManagedHandle[K], maxCap int, h plan.ManagedHandle[K]) (tok, evictedKey string, evicted bool) {
	tok = h.String()
	if _, exists := m[tok]; !exists && len(m) >= maxCap {
		for k := range m {
			delete(m, k)
			evictedKey, evicted = k, true
			break
		}
	}
	m[tok] = h
	return tok, evictedKey, evicted
}

// ResolveHandleArg 按显式句柄优先、其次按句柄令牌查表的顺序解析受管世代句柄。
func ResolveHandleArg[K plan.HandleKind](
	mu *sync.Mutex,
	m map[string]plan.ManagedHandle[K],
	explicit algebraic.Option[plan.ManagedHandle[K]],
	token string,
	errNotFound error,
) (plan.ManagedHandle[K], error) {
	if h, ok := explicit.Get(); ok {
		if !h.IsValid() {
			return ZeroVal[plan.ManagedHandle[K]](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "handle"))
		}
		return h, nil
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return ZeroVal[plan.ManagedHandle[K]](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "handle, handle_token"))
	}
	mu.Lock()
	h, ok := m[tok]
	mu.Unlock()
	if !ok || !h.IsValid() {
		return ZeroVal[plan.ManagedHandle[K]](), domi18n.EF(errNotFound, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "handle_token"), domi18n.BoundStr("value", tok))
	}
	return h, nil
}

// OutcomeJSON 是 execution.ExecutionOutcome 封闭和类型的确定性 JSON 适配器。
type OutcomeJSON struct {
	Outcome execution.ExecutionOutcome
}

// IsZero 报告内嵌执行结果是否为空或无效。
func (o OutcomeJSON) IsZero() bool { return o.Outcome == nil || !o.Outcome.IsValid() }

// MarshalJSONTo 使用 execution.MarshalOutcomeTo 确定性编码封闭执行结果。
func (o OutcomeJSON) MarshalJSONTo(enc *jsontext.Encoder) error {
	return execution.MarshalOutcomeTo(enc, o.Outcome)
}

// BoundedBuffer 实现带字节上限与截断标记的纯内存输出采集器，阻断远端海量输出撑爆 MCP 内存。
type BoundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

// ClampOutputLimit 将调用方请求的字节上限裁剪至 [DefaultMaxExecOutBytes, MaxExecOutBytesCap] 范围。
func ClampOutputLimit(raw uint64) int {
	if raw == 0 {
		return DefaultMaxExecOutBytes
	}
	if raw > uint64(MaxExecOutBytesCap) {
		return MaxExecOutBytesCap
	}
	return int(raw)
}

// NewBoundedBuffer 构造有界内存输出缓冲区。
func NewBoundedBuffer(limit int) *BoundedBuffer {
	if limit <= 0 {
		limit = DefaultMaxExecOutBytes
	} else if limit > MaxExecOutBytesCap {
		limit = MaxExecOutBytesCap
	}
	return &BoundedBuffer{limit: limit}
}

// Write 将字节写入缓冲区并在超出上限时静默截断同时置位 truncated。
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

// String 返回已缓冲内容文本。
func (b *BoundedBuffer) String() string { return b.buf.String() }

// Truncated 报告输出是否发生过截断。
func (b *BoundedBuffer) Truncated() bool { return b.truncated }

// SynthesizeTargetNodeID 为批量/Playbook 目标构造确定性合法的 inventory.NodeID：
// 托管目标直接解析真实 NodeID；IPv6 或非默认端口 AdHoc 目标按末跳规范化端点合成无冲突合法标识。
func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	if kind == option.OriginManaged {
		return inventory.ParseNodeID(rawID)
	}
	hops := connPlan.Hops().Slice()
	if len(hops) == 0 {
		return inventory.ParseNodeID(rawID)
	}
	ep := hops[len(hops)-1].Endpoint()
	if kind == option.OriginOpenSSHVirtual || ep.Port() == 22 {
		if nid, err := inventory.ParseNodeID(rawID); err == nil {
			return nid, nil
		}
	}
	sanitized := sanitizeEndpointHostForID(ep.Host().String())
	if len(sanitized) > 64 {
		dig := strings.TrimPrefix(security.DigestBytes([]byte(ep.String())).String(), "sha256:")
		sanitized = sanitized[:51] + "-" + dig[:12]
	}
	return inventory.ParseNodeID("adhoc-" + sanitized + "-" + strconv.Itoa(int(ep.Port())))
}

func sanitizeEndpointHostForID(host string) string {
	var b strings.Builder
	b.Grow(len(host))
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}
