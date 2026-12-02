package invresolve

import (
	"errors"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// 本包导出的资产与目标解析规范化哨兵错误，由父包 inventory 只读重导出以保持 100% 指针同一性。
var (
	ErrNilContext             = domi18n.Sentinel(domi18n.KeyUCInvNilContext)         // 调用方传入 nil context
	ErrInvalidConfig          = domi18n.Sentinel(domi18n.KeyUCInvInvalidConfig)      // ServiceConfig 参数非法
	ErrServiceNotInitialized  = domi18n.Sentinel(domi18n.KeyUCInvNotInitialized)     // 零值或未初始化 Service
	ErrInvalidTarget          = domi18n.Sentinel(domi18n.KeyUCInvInvalidTarget)      // 目标解析规格非法
	ErrUnsupportedOrigin      = domi18n.Sentinel(domi18n.KeyUCInvUnsupportedOrigin)  // 不支持的目标来源
	ErrMissingUsername        = domi18n.Sentinel(domi18n.KeyUCInvMissingUsername)    // 无法确定登录用户名
	ErrNoAuthMethod           = domi18n.Sentinel(domi18n.KeyUCInvNoAuthMethod)       // 无可用认证方式
	ErrProxyJumpCycle         = domi18n.Sentinel(domi18n.KeyUCInvProxyJumpCycle)     // 跳板链存在环路
	ErrProxyJumpDepthExceeded = domi18n.Sentinel(domi18n.KeyUCInvProxyJumpDepth)     // 跳板深度超限
	ErrNilCallback            = domi18n.Sentinel(domi18n.KeyUCInvNilCallback)        // 作用域闭包回调为空
	ErrInvalidRequest         = domi18n.Sentinel(domi18n.KeyUCInvInvalidRequest)     // 资产操作请求参数非法
	ErrStoreUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvStoreUnavail)       // 缺少资产存储端口
	ErrGateUnavailable        = domi18n.Sentinel(domi18n.KeyUCInvGateUnavail)        // 缺少能力门控端口
	ErrVaultUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvVaultUnavail)       // 缺少凭据库依赖
	ErrKeySignerUnavailable   = domi18n.Sentinel(domi18n.KeyUCInvKeySignerUnavail)   // 缺少私钥签名核验端口
	ErrInteractionUnavailable = domi18n.Sentinel(domi18n.KeyUCInvInteractUnavail)    // 不可交互环境
	ErrClockUnavailable       = domi18n.Sentinel(domi18n.KeyUCInvClockUnavail)       // 缺少时钟端口
	ErrAssetNotFound          = domi18n.Sentinel(domi18n.KeyUCInvAssetNotFound)      // 目标 Host/Identity/Node 缺失
	ErrAssetAlreadyExists     = domi18n.Sentinel(domi18n.KeyUCInvAssetExists)        // 目标标识重复
	ErrAssetStillReferenced   = domi18n.Sentinel(domi18n.KeyUCInvAssetReferenced)    // 存在反向资产引用
	ErrSecretStillReferenced  = domi18n.Sentinel(domi18n.KeyUCInvSecretReferenced)   // 存在 5 位置/Pending 凭据引用
	ErrUnknownImportFormat    = domi18n.Sentinel(domi18n.KeyUCInvUnknownImportFmt)   // 未注册 FormatImporter
	ErrImportConflict         = domi18n.Sentinel(domi18n.KeyUCInvImportConflict)     // 导入存在冲突
	ErrCommitNotApplied       = domi18n.Sentinel(domi18n.KeyUCInvCommitNotApplied)   // CAS 提交确认未生效
	ErrUncertainDurability    = domi18n.Sentinel(domi18n.KeyUCInvUncertainDurable)   // Applied && !Durable
	ErrCommitOutcomeUnknown   = domi18n.Sentinel(domi18n.KeyUCInvCommitUnknown)      // CAS 提交结果未知
	ErrLeaseExpired           = domi18n.Sentinel(domi18n.KeyUCInvLeaseExpired)       // 暂存租约已失效
	ErrEnrollmentAborted      = domi18n.Sentinel(domi18n.KeyUCInvEnrollAborted)      // 首连登记中止未落盘
	ErrEnrollmentUncertain    = domi18n.Sentinel(domi18n.KeyUCInvEnrollUncertain)    // 首连登记不确定终态
	ErrKeyFingerprintMismatch = domi18n.Sentinel(domi18n.KeyUCInvKeyFPMismatch)      // 私钥指纹失配
	ErrCanonicalizeFailed     = domi18n.Sentinel(domi18n.KeyUCInvCanonicalizeFailed) // 主机名两轮 DNS 规范化失败
	ErrAmbiguousTarget        = domi18n.Sentinel(domi18n.KeyUCInvAmbiguousTarget)    // 目标规格匹配多个托管节点存在歧义
)

// AssetReferencedError 与 SecretReferencedError 均为只读结构化删除拒绝错误，
// 分别 Unwrap 为 ErrAssetStillReferenced / ErrSecretStillReferenced 并实现 domi18n.LocalizableNode。
type (
	// AssetReferencedError 描述因仍被其他资产反向引用而拒绝删除的结构化错误。
	//
	//xops:opaque
	//xops:failclosed
	AssetReferencedError struct {
		assetKind, assetID string
		refs               []inventory.AssetReference
		valid              bool
	}
	// SecretReferencedError 描述因仍存在 5 位置或 Pending 凭据引用而拒绝删除的结构化错误。
	//
	//xops:opaque
	//xops:failclosed
	SecretReferencedError struct {
		subject string
		refs    []inventory.SecretReference
		valid   bool
	}
	// AmbiguousTargetError 描述单个目标规格同时匹配多个托管节点时的结构化歧义错误，
	// Unwrap 为 ErrAmbiguousTarget 并实现 domi18n.LocalizableNode，携带规范候选 NodeID 列表供门控全量绑定。
	//
	//xops:opaque
	//xops:failclosed
	AmbiguousTargetError struct {
		target     string
		candidates []string
		valid      bool
	}
)

// NewAssetReferencedError 构造不可变的资产反向引用拒绝错误。
func NewAssetReferencedError(kind, id string, refs []inventory.AssetReference) *AssetReferencedError {
	return &AssetReferencedError{assetKind: kind, assetID: id, refs: slices.Clone(refs), valid: kind != "" && id != "" && len(refs) > 0}
}

// AssetReferencedError 只读访问器与 error/Unwrap/LocalizableNode 接口实现（暴露 ErrAssetStillReferenced）。
func (e *AssetReferencedError) IsValid() bool {
	return e != nil && e.valid && e.assetKind != "" && e.assetID != "" && len(e.refs) > 0
}
func (e *AssetReferencedError) AssetKind() string {
	return ifValid(e, func(v *AssetReferencedError) string { return v.assetKind })
}
func (e *AssetReferencedError) AssetID() string {
	return ifValid(e, func(v *AssetReferencedError) string { return v.assetID })
}
func (e *AssetReferencedError) References() []inventory.AssetReference {
	return ifValid(e, func(v *AssetReferencedError) []inventory.AssetReference { return slices.Clone(v.refs) })
}
func (e *AssetReferencedError) Unwrap() error {
	return PickIf[error](e.IsValid(), ErrAssetStillReferenced, nil)
}
func (e *AssetReferencedError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCInvAssetReferenced)}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrAssetStillReferenced,
		Message: domi18n.NewMessage(
			domi18n.KeyUCInvAssetRefDetail,
			domi18n.BoundStr("kind", e.assetKind),
			domi18n.BoundStr("id", e.assetID),
			domi18n.Int("count", len(e.refs)),
		),
	}
}
func (e *AssetReferencedError) Error() string { return domi18n.CanonicalError(e) }

// NewSecretReferencedError 构造不可变的凭据引用保护拒绝错误。
func NewSecretReferencedError(subject string, refs []inventory.SecretReference) *SecretReferencedError {
	return &SecretReferencedError{subject: subject, refs: slices.Clone(refs), valid: subject != "" && len(refs) > 0}
}

// SecretReferencedError 只读访问器与 error/Unwrap/LocalizableNode 接口实现（暴露 ErrSecretStillReferenced）。
func (e *SecretReferencedError) IsValid() bool {
	return e != nil && e.valid && e.subject != "" && len(e.refs) > 0
}
func (e *SecretReferencedError) Subject() string {
	return ifValid(e, func(v *SecretReferencedError) string { return v.subject })
}
func (e *SecretReferencedError) References() []inventory.SecretReference {
	return ifValid(e, func(v *SecretReferencedError) []inventory.SecretReference { return slices.Clone(v.refs) })
}
func (e *SecretReferencedError) Unwrap() error {
	return PickIf[error](e.IsValid(), ErrSecretStillReferenced, nil)
}
func (e *SecretReferencedError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCInvSecretReferenced)}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrSecretStillReferenced,
		Message: domi18n.NewMessage(
			domi18n.KeyUCInvSecretRefDetail,
			domi18n.BoundStr("subject", e.subject),
			domi18n.Int("count", len(e.refs)),
		),
	}
}
func (e *SecretReferencedError) Error() string { return domi18n.CanonicalError(e) }

// NewAmbiguousTargetError 构造不可变的结构化目标歧义错误，保留规范候选节点 ID 列表。
func NewAmbiguousTargetError(target string, candidates []string) *AmbiguousTargetError {
	clean := slices.DeleteFunc(slices.Clone(candidates), func(s string) bool { return s == "" })
	return &AmbiguousTargetError{target: target, candidates: clean, valid: target != "" && len(clean) > 0}
}

// AmbiguousTargetError 只读访问器与 error/Unwrap/LocalizableNode 接口实现（暴露 ErrAmbiguousTarget）。
func (e *AmbiguousTargetError) IsValid() bool {
	return e != nil && e.valid && e.target != "" && len(e.candidates) > 0
}
func (e *AmbiguousTargetError) Target() string {
	return ifValid(e, func(v *AmbiguousTargetError) string { return v.target })
}
func (e *AmbiguousTargetError) Candidates() []string {
	return ifValid(e, func(v *AmbiguousTargetError) []string { return slices.Clone(v.candidates) })
}
func (e *AmbiguousTargetError) Unwrap() error {
	return PickIf[error](e.IsValid(), ErrAmbiguousTarget, nil)
}
func (e *AmbiguousTargetError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCInvAmbiguousTarget)}
	}
	return domi18n.ErrorNode{
		Sentinel: ErrAmbiguousTarget,
		Message:  domi18n.NewMessage(domi18n.KeyUCInvAmbiguousTargetDetail, domi18n.BoundStr("target", e.target), domi18n.BoundStr("nodes", strings.Join(e.candidates, ", "))),
	}
}
func (e *AmbiguousTargetError) Error() string { return domi18n.CanonicalError(e) }

// AmbiguousTargetCandidates 从错误链中提取目标歧义错误携带的全部规范候选 NodeID 副本。
func AmbiguousTargetCandidates(err error) ([]string, bool) {
	if ae, ok := errors.AsType[*AmbiguousTargetError](err); ok && ae.IsValid() {
		return ae.Candidates(), true
	}
	return nil, false
}

func ifValid[R interface{ IsValid() bool }, T any](r R, fn func(R) T) T {
	if !r.IsValid() {
		return ZeroVal[T]()
	}
	return fn(r)
}

// ZeroVal 返回任意类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// PickIf 在纯值表达式中根据布尔条件返回 yes 或 no。
func PickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

// ErrMsg 返回非空错误的规范英文文本，nil 返回空串。
func ErrMsg(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

// WrapCommitError 按 cause > detail > sentinel 优先级包装资产提交/登记错误。
func WrapCommitError(sentinel error, detail string, cause error) error {
	if cause != nil {
		return domi18n.WrapSentinel(sentinel, cause)
	}
	if detail != "" {
		return domi18n.WrapSentinelDetail(sentinel, nil, detail)
	}
	return sentinel
}

// ValidateExtraPending 校验附加 Pending 凭据引用列表中的每个 SecretRef 均有效。
func ValidateExtraPending(extra []inventory.PendingSecretRef) error {
	for i, p := range extra {
		if !p.Ref.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "ExtraPending"), domi18n.Int("index", i))
		}
	}
	return nil
}
