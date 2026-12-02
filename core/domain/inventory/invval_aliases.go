package inventory

import (
	"crypto/sha256"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/invval"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// 下述哨兵错误、常量、类型别名与单行转发函数重导出公开叶包 core/domain/inventory/invval 中
// 迁移自父包与共享领域值对象的全部导出类型、常量、哨兵错误与构造器，保证 core/ 与根模块全部调用方
// 100% 源码与二进制兼容；无错误布尔派生辅助函数 TryParse* 仅保留于 invval 包内，不在此重导出；
// //xops:opaque、//xops:failclosed 与 //xops:canonicalhash 契约唯一归属 invval 原始类型定义处，绝不在别名处重复标注。

// 跨包只读重导出 invval 共享规范哨兵错误，确保 errors.Is 指针同一性。
var (
	ErrInvalidID            = invval.ErrInvalidID
	ErrInvalidKeySpec       = invval.ErrInvalidKeySpec
	ErrInvalidChallengeRule = invval.ErrInvalidChallengeRule
	ErrInvalidAuthMethod    = invval.ErrInvalidAuthMethod
	ErrInvalidNode          = invval.ErrInvalidNode
	ErrInvalidProfile       = invval.ErrInvalidProfile
	ErrInvalidSyncSource    = invval.ErrInvalidSyncSource
	ErrInvalidAdHocRule     = invval.ErrInvalidAdHocRule
	ErrInvalidGraph         = invval.ErrInvalidGraph
	ErrInvalidImportBundle  = invval.ErrInvalidImportBundle
	ErrNilWriter            = invval.ErrNilWriter
	ErrNilReceiver          = invval.ErrNilReceiver
)

// 持久化提权策略、模板/规则上限、引用位置、命名空间、导入决策、同步模式与合并策略枚举常量重导出。
const (
	MaxPrivilegePromptPatternBytes = invval.MaxPrivilegePromptPatternBytes
	MaxNodeProfiles                = invval.MaxNodeProfiles
	MaxAdHocRules                  = invval.MaxAdHocRules
	MaxAdHocRuleCIDRs              = invval.MaxAdHocRuleCIDRs
	MaxAdHocRuleDomains            = invval.MaxAdHocRuleDomains

	ChallengeRuleKindInvalid       = invval.ChallengeRuleKindInvalid
	ChallengeRuleKindTOTP          = invval.ChallengeRuleKindTOTP
	ChallengeRuleKindSecretRef     = invval.ChallengeRuleKindSecretRef
	ChallengeRuleKindCommand       = invval.ChallengeRuleKindCommand
	ChallengeRuleKindLoginPassword = invval.ChallengeRuleKindLoginPassword

	AuthMethodKindInvalid             = invval.AuthMethodKindInvalid
	AuthMethodKindPassword            = invval.AuthMethodKindPassword
	AuthMethodKindPrivateKey          = invval.AuthMethodKindPrivateKey
	AuthMethodKindAgent               = invval.AuthMethodKindAgent
	AuthMethodKindKeyboardInteractive = invval.AuthMethodKindKeyboardInteractive
	AuthMethodKindComposite           = invval.AuthMethodKindComposite

	PrivilegePolicyInvalid = invval.PrivilegePolicyInvalid
	PrivilegePolicyNone    = invval.PrivilegePolicyNone
	PrivilegePolicySudo    = invval.PrivilegePolicySudo
	PrivilegePolicySu      = invval.PrivilegePolicySu
	PrivilegePolicyDoas    = invval.PrivilegePolicyDoas
	PrivilegePolicyAuto    = invval.PrivilegePolicyAuto

	NamespaceInvalid = invval.NamespaceInvalid
	NamespaceManaged = invval.NamespaceManaged

	AssetRefLocationInvalid      = invval.AssetRefLocationInvalid
	AssetRefNodeHost             = invval.AssetRefNodeHost
	AssetRefNodeIdentity         = invval.AssetRefNodeIdentity
	AssetRefNodeProxyJump        = invval.AssetRefNodeProxyJump
	AssetRefNodeParent           = invval.AssetRefNodeParent
	AssetRefGlobalProxyJump      = invval.AssetRefGlobalProxyJump
	AssetRefNodeProfile          = invval.AssetRefNodeProfile
	AssetRefProfileIdentity      = invval.AssetRefProfileIdentity
	AssetRefProfileProxyJump     = invval.AssetRefProfileProxyJump
	AssetRefGraphDefaultIdentity = invval.AssetRefGraphDefaultIdentity
	AssetRefAdHocRuleProfile     = invval.AssetRefAdHocRuleProfile

	SecretLocInvalid              = invval.SecretLocInvalid
	SecretLocAuthPassword         = invval.SecretLocAuthPassword
	SecretLocPrivateKeyPassphrase = invval.SecretLocPrivateKeyPassphrase
	SecretLocChallengeTOTP        = invval.SecretLocChallengeTOTP
	SecretLocChallengeSecret      = invval.SecretLocChallengeSecret
	SecretLocNodePrivilege        = invval.SecretLocNodePrivilege
	SecretLocProfilePrivilege     = invval.SecretLocProfilePrivilege
	SecretLocPending              = invval.SecretLocPending

	ImportActionInvalid   = invval.ImportActionInvalid
	ImportActionAdd       = invval.ImportActionAdd
	ImportActionUnchanged = invval.ImportActionUnchanged
	ImportActionConflict  = invval.ImportActionConflict
	ImportActionUpdate    = invval.ImportActionUpdate
	ImportActionPrune     = invval.ImportActionPrune

	ImportSyncInvalid = invval.ImportSyncInvalid
	ImportSyncAddOnly = invval.ImportSyncAddOnly
	ImportSyncUpsert  = invval.ImportSyncUpsert
	ImportSyncPrune   = invval.ImportSyncPrune

	ImportMergeInvalid            = invval.ImportMergeInvalid
	ImportMergePreserveManual     = invval.ImportMergePreserveManual
	ImportMergeSyncNativeMetadata = invval.ImportMergeSyncNativeMetadata
)

// 强类型资产标识、凭据路径、公钥指纹、持久化提权策略、Profile、SyncSource、AdHocRule、DAG/引用与叶子导入值对象的精确 Go 类型别名。
type (
	HostID               = invval.HostID
	IdentityID           = invval.IdentityID
	NodeID               = invval.NodeID
	ProfileID            = invval.ProfileID
	Alias                = invval.Alias
	Tag                  = invval.Tag
	KeyPathSpec          = invval.KeyPathSpec
	CertPathSpec         = invval.CertPathSpec
	AgentSpec            = invval.AgentSpec
	KeyFingerprint       = invval.KeyFingerprint
	KeyPassphraseBinding = invval.KeyPassphraseBinding

	ChallengeRuleKind = invval.ChallengeRuleKind
	AuthMethodKind    = invval.AuthMethodKind

	PrivilegePolicyKind = invval.PrivilegePolicyKind
	PrivilegePolicySpec = invval.PrivilegePolicySpec
	PrivilegePolicy     = invval.PrivilegePolicy

	NamespaceKind = invval.NamespaceKind
	TargetKey     = invval.TargetKey
	DAGCycle      = invval.DAGCycle
	DAGReport     = invval.DAGReport

	AssetRefLocation  = invval.AssetRefLocation
	SecretRefLocation = invval.SecretRefLocation
	AssetReference    = invval.AssetReference
	SecretReference   = invval.SecretReference
	PendingSecretRef  = invval.PendingSecretRef

	ProfileSpec    = invval.ProfileSpec
	Profile        = invval.Profile
	SyncSourceSpec = invval.SyncSourceSpec
	SyncSource     = invval.SyncSource
	SyncScope      = invval.SyncScope
	AdHocRuleSpec  = invval.AdHocRuleSpec
	AdHocRule      = invval.AdHocRule
	AdHocRuleSet   = invval.AdHocRuleSet

	ImportWarning     = invval.ImportWarning
	ImportActionKind  = invval.ImportActionKind
	ImportSyncMode    = invval.ImportSyncMode
	ImportMergePolicy = invval.ImportMergePolicy
	ImportEntry       = invval.ImportEntry
	ImportReport      = invval.ImportReport
)

// 强类型资产标识与凭据路径规格构造单行转发函数。
func ParseHostID(raw string) (HostID, error)             { return invval.ParseHostID(raw) }
func ParseIdentityID(raw string) (IdentityID, error)     { return invval.ParseIdentityID(raw) }
func ParseNodeID(raw string) (NodeID, error)             { return invval.ParseNodeID(raw) }
func ParseProfileID(raw string) (ProfileID, error)       { return invval.ParseProfileID(raw) }
func ParseAlias(raw string) (Alias, error)               { return invval.ParseAlias(raw) }
func ParseTag(raw string) (Tag, error)                   { return invval.ParseTag(raw) }
func ParseKeyPathSpec(raw string) (KeyPathSpec, error)   { return invval.ParseKeyPathSpec(raw) }
func ParseCertPathSpec(raw string) (CertPathSpec, error) { return invval.ParseCertPathSpec(raw) }
func ParseAgentSpec(raw string) (AgentSpec, error)       { return invval.ParseAgentSpec(raw) }
func KeyFingerprintFromSHA256(sum [sha256.Size]byte) KeyFingerprint {
	return invval.KeyFingerprintFromSHA256(sum)
}
func ParseKeyFingerprint(raw string) (KeyFingerprint, error) { return invval.ParseKeyFingerprint(raw) }
func NewKeyPassphraseBinding(ref secret.Ref, fp KeyFingerprint) (KeyPassphraseBinding, error) {
	return invval.NewKeyPassphraseBinding(ref, fp)
}

// 持久化提权策略、认证/质询类别、端点 ID 派生、DAG/引用位置、Profile、SyncSource、AdHocRule 与叶子导入类型构造单行转发函数。
func ParseChallengeRuleKind(raw string) (ChallengeRuleKind, error) {
	return invval.ParseChallengeRuleKind(raw)
}
func ParseAuthMethodKind(raw string) (AuthMethodKind, error) { return invval.ParseAuthMethodKind(raw) }
func IsBareIPLiteral(raw string) bool                        { return invval.IsBareIPLiteral(raw) }
func DeriveNodeIDFromTemplate(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	return invval.DeriveNodeIDFromTemplate(current, oldUser, oldEP, newUser, newEP)
}
func DeriveSyncedNodeID(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	return invval.DeriveSyncedNodeID(current, oldUser, oldEP, newUser, newEP)
}
func DeriveSyncedHostID(current HostID, oldNodeID, newNodeID NodeID, oldEP, newEP netaddr.Endpoint) (HostID, bool) {
	return invval.DeriveSyncedHostID(current, oldNodeID, newNodeID, oldEP, newEP)
}
func DeriveSyncedIdentityID(current IdentityID, oldNodeID, newNodeID NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (IdentityID, bool) {
	return invval.DeriveSyncedIdentityID(current, oldNodeID, newNodeID, oldUser, oldEP, newUser, newEP)
}
func DetectNodeIDEndpointMismatch(id NodeID, user option.Username, ep netaddr.Endpoint) (string, bool) {
	return invval.DetectNodeIDEndpointMismatch(id, user, ep)
}
func ParsePrivilegePolicyKind(raw string) (PrivilegePolicyKind, error) {
	return invval.ParsePrivilegePolicyKind(raw)
}
func NewPrivilegePolicy(spec PrivilegePolicySpec) (PrivilegePolicy, error) {
	return invval.NewPrivilegePolicy(spec)
}
func ParseNamespaceKind(raw string) (NamespaceKind, error) { return invval.ParseNamespaceKind(raw) }
func NewTargetKey(ns NamespaceKind, name string) (TargetKey, error) {
	return invval.NewTargetKey(ns, name)
}
func ParseTargetKey(raw string) (TargetKey, error) { return invval.ParseTargetKey(raw) }
func ParseAssetRefLocation(raw string) (AssetRefLocation, error) {
	return invval.ParseAssetRefLocation(raw)
}
func ParseSecretRefLocation(raw string) (SecretRefLocation, error) {
	return invval.ParseSecretRefLocation(raw)
}
func ProfilePrivSecretRefs(p Profile) []secret.Ref          { return invval.ProfilePrivSecretRefs(p) }
func NewProfile(spec ProfileSpec) (Profile, error)          { return invval.NewProfile(spec) }
func NewSyncSource(spec SyncSourceSpec) (SyncSource, error) { return invval.NewSyncSource(spec) }
func NewSyncScope(format, sourceKey string) (SyncScope, error) {
	return invval.NewSyncScope(format, sourceKey)
}
func NewAdHocRule(spec AdHocRuleSpec) (AdHocRule, error)      { return invval.NewAdHocRule(spec) }
func EmptyAdHocRuleSet() AdHocRuleSet                         { return invval.EmptyAdHocRuleSet() }
func NewAdHocRuleSet(rules []AdHocRule) (AdHocRuleSet, error) { return invval.NewAdHocRuleSet(rules) }
func NewImportWarning(code, subject, message string) (ImportWarning, error) {
	return invval.NewImportWarning(code, subject, message)
}
func NewLocalizedImportWarning(code, subject string, msg domi18n.Message) (ImportWarning, error) {
	return invval.NewLocalizedImportWarning(code, subject, msg)
}
func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return invval.ParseImportActionKind(raw)
}
func ParseImportSyncMode(raw string) (ImportSyncMode, error) { return invval.ParseImportSyncMode(raw) }
func ParseImportMergePolicy(raw string) (ImportMergePolicy, error) {
	return invval.ParseImportMergePolicy(raw)
}
