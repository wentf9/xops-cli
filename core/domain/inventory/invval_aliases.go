package inventory

import (
	"crypto/sha256"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/invval"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// 下述哨兵错误、常量、类型别名与单行转发函数完整重导出公开叶包 core/domain/inventory/invval，
// 保证 core/ 与根模块全部调用方 100% 源码与二进制零破坏兼容；
// //xops:opaque、//xops:failclosed 与 //xops:canonicalhash 契约唯一归属 invval 原始类型定义处，绝不在别名处重复标注。

// 跨包只读重导出 invval 共享规范哨兵错误，确保 errors.Is 指针同一性。
var (
	ErrInvalidID           = invval.ErrInvalidID
	ErrInvalidKeySpec      = invval.ErrInvalidKeySpec
	ErrInvalidAuthMethod   = invval.ErrInvalidAuthMethod
	ErrInvalidNode         = invval.ErrInvalidNode
	ErrInvalidImportBundle = invval.ErrInvalidImportBundle
	ErrNilWriter           = invval.ErrNilWriter
	ErrNilReceiver         = invval.ErrNilReceiver
)

// 持久化提权策略与导入决策枚举常量重导出。
const (
	MaxPrivilegePromptPatternBytes = invval.MaxPrivilegePromptPatternBytes

	PrivilegePolicyInvalid = invval.PrivilegePolicyInvalid
	PrivilegePolicyNone    = invval.PrivilegePolicyNone
	PrivilegePolicySudo    = invval.PrivilegePolicySudo
	PrivilegePolicySu      = invval.PrivilegePolicySu
	PrivilegePolicyDoas    = invval.PrivilegePolicyDoas
	PrivilegePolicyAuto    = invval.PrivilegePolicyAuto

	ImportActionInvalid   = invval.ImportActionInvalid
	ImportActionAdd       = invval.ImportActionAdd
	ImportActionUnchanged = invval.ImportActionUnchanged
	ImportActionConflict  = invval.ImportActionConflict
)

// 强类型资产标识、凭据路径、公钥指纹、持久化提权策略与叶子导入值对象的精确 Go 类型别名。
type (
	HostID               = invval.HostID
	IdentityID           = invval.IdentityID
	NodeID               = invval.NodeID
	Alias                = invval.Alias
	Tag                  = invval.Tag
	KeyPathSpec          = invval.KeyPathSpec
	CertPathSpec         = invval.CertPathSpec
	AgentSpec            = invval.AgentSpec
	KeyFingerprint       = invval.KeyFingerprint
	KeyPassphraseBinding = invval.KeyPassphraseBinding

	PrivilegePolicyKind = invval.PrivilegePolicyKind
	PrivilegePolicySpec = invval.PrivilegePolicySpec
	PrivilegePolicy     = invval.PrivilegePolicy

	ImportWarning    = invval.ImportWarning
	ImportActionKind = invval.ImportActionKind
	ImportEntry      = invval.ImportEntry
	ImportReport     = invval.ImportReport
)

// 强类型资产标识与凭据路径规格构造单行转发函数。
func ParseHostID(raw string) (HostID, error)             { return invval.ParseHostID(raw) }
func ParseIdentityID(raw string) (IdentityID, error)     { return invval.ParseIdentityID(raw) }
func ParseNodeID(raw string) (NodeID, error)             { return invval.ParseNodeID(raw) }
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

// 持久化提权策略与叶子导入类型构造单行转发函数。
func ParsePrivilegePolicyKind(raw string) (PrivilegePolicyKind, error) {
	return invval.ParsePrivilegePolicyKind(raw)
}
func NewPrivilegePolicy(spec PrivilegePolicySpec) (PrivilegePolicy, error) {
	return invval.NewPrivilegePolicy(spec)
}
func NewImportWarning(code, subject, message string) (ImportWarning, error) {
	return invval.NewImportWarning(code, subject, message)
}
func NewLocalizedImportWarning(code, subject string, msg domi18n.Message) (ImportWarning, error) {
	return invval.NewLocalizedImportWarning(code, subject, msg)
}
func ParseImportActionKind(raw string) (ImportActionKind, error) {
	return invval.ParseImportActionKind(raw)
}
