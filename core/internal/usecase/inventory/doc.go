// Package inventory 实现 XOps v2 全量资产管理与目标解析用例服务（ADR-004 / ADR-006 / ADR-008 / ADR-009 / ADR-019 / ADR-021）。
//
// 核心职责：
//   - 3 级目标解析 ResolveTarget：本地托管资产（Node > Profiles > DefaultIdentity > Global，4 槽求解）→ 顶层只读 AdHocRules -> Profile（仅 CLI 末跳，严格 INV-E2）→ 只读 DNS 诊断探测（常规连接计划期零单 IP 冻结）；
//   - MCP 物理沙箱隔离 ForMCPSandbox()：共享活跃首连租约状态，强制锁死 AllowAdHocRules=false、清空解析期 AdHocRules、剥离 FileFormatImporter 能力并禁止 FilePath/Prune；
//   - 乐观并发 CAS CRUD（Host / Identity / Profile / DefaultIdentity / Node / RenameNode）：写前全图 NewGraph 与含孤立 Profile 的 Tarjan SCC ProxyJump DAG 校验，严分 Durability 状态；
//   - 删除前反向引用（含 Profile/DefaultIdentity/AdHocRules）与 6 位置+Pending 凭据保护/有界非取消安全回收；
//   - 统一 FormatImporter / FileFormatImporter 离线导入与声明式幂等同步调度（AddOnly / Upsert / Prune，全量节点门控与审批防重放）；
//   - 只读零泄露 Doctor、锁外执行 I/O 的全作用域 WithPendingEnrollment（PendingEnrollFSM）与加密私钥登记（VaultSagaFSM）。
package inventory

import (
	"time"

	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

const (
	toolInventory           = "inventory"
	defaultMaxJumpDepth     = 16
	maxAllowedJumpDepth     = 31
	maxPlanHops             = 32
	defaultPendingEnrollTTL = 5 * time.Minute
	cleanupEffectTimeout    = 5 * time.Second
)

// 本包导出的规范化哨兵错误，与内部叶包 invresolve 保持指针同一性，100% 兼容既有错误语义。
var (
	ErrNilContext             = invresolve.ErrNilContext             // 调用方传入 nil context
	ErrInvalidConfig          = invresolve.ErrInvalidConfig          // ServiceConfig 参数非法
	ErrServiceNotInitialized  = invresolve.ErrServiceNotInitialized  // 零值或未初始化 Service
	ErrInvalidTarget          = invresolve.ErrInvalidTarget          // 目标解析规格非法
	ErrUnsupportedOrigin      = invresolve.ErrUnsupportedOrigin      // 不支持的目标来源
	ErrMissingUsername        = invresolve.ErrMissingUsername        // 无法确定登录用户名
	ErrNoAuthMethod           = invresolve.ErrNoAuthMethod           // 无可用认证方式
	ErrProxyJumpCycle         = invresolve.ErrProxyJumpCycle         // 跳板链存在环路
	ErrProxyJumpDepthExceeded = invresolve.ErrProxyJumpDepthExceeded // 跳板深度超限
	ErrNilCallback            = invresolve.ErrNilCallback            // 作用域闭包回调为空
	ErrInvalidRequest         = invresolve.ErrInvalidRequest         // 资产操作请求参数非法
	ErrStoreUnavailable       = invresolve.ErrStoreUnavailable       // 缺少资产存储端口
	ErrGateUnavailable        = invresolve.ErrGateUnavailable        // 缺少能力门控端口
	ErrVaultUnavailable       = invresolve.ErrVaultUnavailable       // 缺少凭据库依赖
	ErrKeySignerUnavailable   = invresolve.ErrKeySignerUnavailable   // 缺少私钥签名核验端口
	ErrInteractionUnavailable = invresolve.ErrInteractionUnavailable // 不可交互环境
	ErrClockUnavailable       = invresolve.ErrClockUnavailable       // 缺少时钟端口
	ErrAssetNotFound          = invresolve.ErrAssetNotFound          // 目标 Host/Identity/Profile/Node 缺失
	ErrAssetAlreadyExists     = invresolve.ErrAssetAlreadyExists     // 目标标识重复
	ErrAssetStillReferenced   = invresolve.ErrAssetStillReferenced   // 存在反向资产引用
	ErrSecretStillReferenced  = invresolve.ErrSecretStillReferenced  // 存在 6 位置/Pending 凭据引用
	ErrUnknownImportFormat    = invresolve.ErrUnknownImportFormat    // 未注册 FormatImporter
	ErrImportConflict         = invresolve.ErrImportConflict         // 导入存在冲突
	ErrCommitNotApplied       = invresolve.ErrCommitNotApplied       // CAS 提交确认未生效
	ErrUncertainDurability    = invresolve.ErrUncertainDurability    // Applied && !Durable
	ErrCommitOutcomeUnknown   = invresolve.ErrCommitOutcomeUnknown   // CAS 提交结果未知
	ErrLeaseExpired           = invresolve.ErrLeaseExpired           // 暂存租约已失效
	ErrEnrollmentAborted      = invresolve.ErrEnrollmentAborted      // 首连登记中止未落盘
	ErrEnrollmentUncertain    = invresolve.ErrEnrollmentUncertain    // 首连登记不确定终态
	ErrKeyFingerprintMismatch = invresolve.ErrKeyFingerprintMismatch // 私钥指纹失配
	ErrAmbiguousTarget        = invresolve.ErrAmbiguousTarget        // 目标规格匹配多个托管节点存在歧义
)

// RetainedSecret 复用 credential.RetainedSecret，描述因仍存在 6 位置或 Pending 引用而被安全保留的凭据条目。
type RetainedSecret = credential.RetainedSecret

// AssetReferencedError、SecretReferencedError 与 AmbiguousTargetError 复用内部叶包 invresolve 的只读结构化错误定义，
// 分别 Unwrap 为 ErrAssetStillReferenced / ErrSecretStillReferenced / ErrAmbiguousTarget 并实现 domi18n.LocalizableNode。
type (
	AssetReferencedError  = invresolve.AssetReferencedError
	SecretReferencedError = invresolve.SecretReferencedError
	AmbiguousTargetError  = invresolve.AmbiguousTargetError
)

// AmbiguousTargetCandidates 从错误链中提取目标歧义错误携带的全部规范候选 NodeID 列表（供上层安全门控全量绑定）。
func AmbiguousTargetCandidates(err error) ([]string, bool) {
	return invresolve.AmbiguousTargetCandidates(err)
}
