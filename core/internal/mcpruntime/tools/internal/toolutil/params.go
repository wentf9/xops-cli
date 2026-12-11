// Package toolutil 提供 MCP 工具的无状态参数解析、校验与规范化辅助。
package toolutil

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultMaxExecOutBytes = 1 << 20
	MaxExecOutBytesCap     = 8 << 20
)

func DecodeToolArgs[T any](raw jsontext.Value) (T, error) {
	var out T
	if err := protocol.UnmarshalStrict([]byte(raw), &out); err != nil {
		return algebraic.Zero[T](), err
	}
	return out, nil
}

func ParseOptionalRevision(raw string) (algebraic.Option[ports.Revision], error) {
	revOpt, err := ports.ParseOptionalRevision(raw)
	if err != nil {
		return algebraic.None[ports.Revision](), fmt.Errorf("%w: expected_revision is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return revOpt, nil
}

func ParseOptionalPerm(opt algebraic.Option[uint32]) (algebraic.Option[fs.FileMode], error) {
	v, ok := opt.Get()
	if !ok {
		return algebraic.None[fs.FileMode](), nil
	}
	if v == 0 || v > 0o777 {
		return algebraic.None[fs.FileMode](), fmt.Errorf("%w: invalid file permission mode %s", protocol.ErrInvalidParams, strconv.FormatUint(uint64(v), 8))
	}
	return algebraic.Some(fs.FileMode(v)), nil
}

func DecodeBase64Strict(raw string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decoding failed: %w", protocol.ErrInvalidParams, err)
	}
	return b, nil
}

func DecodeTextOrBase64(text algebraic.Option[string], b64 algebraic.Option[string]) ([]byte, error) {
	tVal, hasT := text.Get()
	bVal, hasB := b64.Get()
	if hasT == hasB {
		return nil, fmt.Errorf("%w: exactly one of text, base64 must be specified", protocol.ErrInvalidParams)
	}
	if hasB {
		return DecodeBase64Strict(bVal)
	}
	return []byte(tVal), nil
}

func ParseRemotePathParam(name, raw string) (pathalg.RemotePath, error) {
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), fmt.Errorf("%w: %s is invalid: %w", protocol.ErrInvalidParams, name, err)
	}
	return p, nil
}

func ParseOptionalDigest(raw string) (algebraic.Option[security.Digest], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[security.Digest](), nil
	}
	d, err := security.ParseDigest(raw)
	if err != nil {
		return algebraic.None[security.Digest](), fmt.Errorf("%w: expected_digest is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(d), nil
}

func ParseOptionalOpID(raw string) (algebraic.Option[security.OperationID], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[security.OperationID](), nil
	}
	id, err := security.ParseOperationID(raw)
	if err != nil {
		return algebraic.None[security.OperationID](), fmt.Errorf("%w: transfer_id is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(id), nil
}

func OptionalStringReader(s string) io.Reader {
	if s == "" {
		return nil
	}
	return strings.NewReader(s)
}

func ValidateRisk(risk algebraic.Option[security.RiskLevel]) (algebraic.Option[security.RiskLevel], error) {
	if rv, ok := risk.Get(); ok && !rv.IsValid() {
		return algebraic.None[security.RiskLevel](), fmt.Errorf("%w: risk is invalid", protocol.ErrInvalidParams)
	}
	return risk, nil
}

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

func SnapshotMapValues[V any](m map[string]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func StoreHandleMap[K plan.HandleKind](m map[string]plan.ManagedHandle[K], maxCap int, h plan.ManagedHandle[K]) string {
	tok, _, _ := StoreHandleMapWithEvict(m, maxCap, h)
	return tok
}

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

func ResolveHandleArg[K plan.HandleKind](
	mu *sync.Mutex,
	m map[string]plan.ManagedHandle[K],
	explicit algebraic.Option[plan.ManagedHandle[K]],
	token string,
	errNotFound error,
) (plan.ManagedHandle[K], error) {
	if h, ok := explicit.Get(); ok {
		if !h.IsValid() {
			return algebraic.Zero[plan.ManagedHandle[K]](), fmt.Errorf("%w: handle is invalid", protocol.ErrInvalidParams)
		}
		return h, nil
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return algebraic.Zero[plan.ManagedHandle[K]](), fmt.Errorf("%w: exactly one of handle, handle_token must be specified", protocol.ErrInvalidParams)
	}
	mu.Lock()
	h, ok := m[tok]
	mu.Unlock()
	if !ok || !h.IsValid() {
		return algebraic.Zero[plan.ManagedHandle[K]](), fmt.Errorf("%w: unknown handle_token: %s", errNotFound, tok)
	}
	return h, nil
}

type OutcomeJSON = wirecodec.OutcomeJSON

type BoundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func ClampOutputLimit(raw uint64) int {
	if raw == 0 {
		return DefaultMaxExecOutBytes
	}
	if raw > uint64(MaxExecOutBytesCap) {
		return MaxExecOutBytesCap
	}
	return int(raw)
}

func NewBoundedBuffer(limit int) *BoundedBuffer {
	if limit <= 0 {
		limit = DefaultMaxExecOutBytes
	} else if limit > MaxExecOutBytesCap {
		limit = MaxExecOutBytesCap
	}
	return &BoundedBuffer{limit: limit}
}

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

func (b *BoundedBuffer) String() string { return b.buf.String() }

func (b *BoundedBuffer) Truncated() bool { return b.truncated }

func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return resolver.SynthesizeTargetNodeID(rawID, kind, connPlan)
}
