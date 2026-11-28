package security

import (
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security/internal/secutil"
)

// canonicalEncoder 组合底层无反射字节写入原语与本包安全领域类型的规范编码方法。
type canonicalEncoder struct {
	*secutil.CanonicalWriter
}

func newCanonicalEncoder(w io.Writer) *canonicalEncoder {
	return &canonicalEncoder{CanonicalWriter: secutil.NewCanonicalWriter(w)}
}

func digestCanonical(writeFn func(io.Writer) error) (Digest, error) {
	sum, err := secutil.DigestCanonical(writeFn)
	if err != nil {
		return Digest{}, err
	}
	return DigestFromSHA256(sum), nil
}

func (e *canonicalEncoder) writeOptEndpoint(opt algebraic.Option[netaddr.Endpoint]) {
	ep, ok := opt.Get()
	e.WriteOpt(ok, ep.IsValid(), ErrInvalidOperationBinding, func() { e.WriteString(ep.String()) })
}

func (e *canonicalEncoder) writeOptDigest(opt algebraic.Option[Digest]) {
	d, ok := opt.Get()
	sum, valid := d.Bytes()
	e.WriteOpt(ok, valid, ErrInvalidDigest, func() { e.WriteBytes(sum[:]) })
}

func (e *canonicalEncoder) writeDecision(d GuardrailDecision) error {
	if d == nil || !d.IsValid() {
		e.Fail(ErrInvalidDecision)
		return ErrInvalidDecision
	}
	switch v := d.(type) {
	case *DecisionDeny:
		e.WriteUint8(uint8(DecisionKindDeny))
		e.WriteString(v.code)
		e.WriteString(v.reason)
	case *DecisionNeedApproval:
		e.WriteUint8(uint8(DecisionKindNeedApproval))
		e.WriteUint8(uint8(v.risk))
		e.WriteString(v.reason)
	case *DecisionAllow:
		e.WriteUint8(uint8(DecisionKindAllow))
		e.WriteString(v.reason)
	default:
		e.Fail(ErrInvalidDecision)
		return ErrInvalidDecision
	}
	return e.Err()
}
