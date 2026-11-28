// Package security 提供 XOps v2 纯函数数学安全内核。
//
// 本包及无环内部叶包 internal/secutil 恪守 100% 纯数学与零副作用铁律（零 sync/sync/atomic/context/os/net/reflect/crypto/rand/time.Now）：
//   - 有界安全格：Verdict 交半格、RiskLevel 并半格（零值 RiskUnknown 失败关闭）、
//     GuardrailDecision 封闭和类型及 NodeOverrides 顺序无关格折叠；
//   - 幻影能力封闭类型集：Capability（CapInspect..CapMutate）及序列化枚举 CapabilityKind；
//   - 操作与链路身份、规范绑定与审批信封：TraceID、OperationID、SHA-256 Digest、经 digestcover 静态校验的 OperationBinding 与
//     ApprovalEnvelope，以及双阶段路径规范化升级判定 CanonicalScopeEscalated。
//
// 架构隔离铁律（ADR-008）：运行期能力证明 Authorized[C] 物理独占定义于 core/internal/gate，严禁在本包定义。
package security

import (
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security/internal/secutil"
)

const maxOperationIDLen = secutil.MaxOperationIDLen

// 本包导出的规范化哨兵错误集合，均由失败关闭路径显式返回以便调用方使用 errors.Is 判定。
var (
	ErrInvalidVerdict          = domi18n.Sentinel(domi18n.KeySecurityInvalidVerdict)
	ErrInvalidRiskLevel        = domi18n.Sentinel(domi18n.KeySecurityInvalidRiskLevel)
	ErrInvalidDecision         = domi18n.Sentinel(domi18n.KeySecurityInvalidDecision)
	ErrInvalidCapability       = domi18n.Sentinel(domi18n.KeySecurityInvalidCapability)
	ErrInvalidGlob             = domi18n.Sentinel(domi18n.KeySecurityInvalidGlob)
	ErrInvalidNodeOverride     = domi18n.Sentinel(domi18n.KeySecurityInvalidNodeOverride)
	ErrInvalidTraceID          = domi18n.Sentinel(domi18n.KeySecurityInvalidTraceID)
	ErrInvalidOperationID      = domi18n.Sentinel(domi18n.KeySecurityInvalidOperationID)
	ErrNilEntropy              = domi18n.Sentinel(domi18n.KeySecurityNilEntropy)
	ErrInvalidDigest           = domi18n.Sentinel(domi18n.KeySecurityInvalidDigest)
	ErrInvalidOperationBinding = domi18n.Sentinel(domi18n.KeySecurityInvalidBinding)
	ErrInvalidApprovalEnvelope = domi18n.Sentinel(domi18n.KeySecurityInvalidEnvelope)
	ErrInvalidScopeSnapshot    = domi18n.Sentinel(domi18n.KeySecurityInvalidScope)
	ErrNilWriter               = domi18n.Sentinel(domi18n.KeySecurityNilWriter)
	ErrNilReceiver             = domi18n.Sentinel(domi18n.KeySecurityNilReceiver)
)

func pickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

func optInvalid[T interface{ IsValid() bool }](opt algebraic.Option[T]) bool {
	v, ok := opt.Get()
	return ok && !v.IsValid()
}

func equalOpt[T interface{ Equal(T) bool }](a, b algebraic.Option[T]) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || va.Equal(vb))
}

func unmarshalTextWithReset[T any](dst *T, zero T, text []byte, parse func(string) (T, error)) error {
	return secutil.UnmarshalTextWithReset(dst, zero, text, ErrNilReceiver, parse)
}

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return secutil.UnmarshalJSONWithNullReject(dst, dec, ErrNilReceiver, baseErr, build)
}
