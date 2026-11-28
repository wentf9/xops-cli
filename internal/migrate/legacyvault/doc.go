// Package legacyvault 是 ADR-018 独立迁移层的极窄只读旧凭据解密叶包（LayerMigrateVault）。
//
// 本包承担以下四类只读迁移职责，严格遵循「零写副作用、零明文逃逸、0 //nolint:」不变量：
//   - 旧离线加密凭据库（feat/openssh-compatibility 冻结 v1 容器：XOPSCURR / XOPSMETA / XOPSMANF / XOPSITEM）
//     的无锁验签快照读（绝不调用 osfs.WithSidecarLock，绝不在旧目录创建 .lock 或修改任何字节/mtime）；
//   - INV-F1 加密私钥口令解密补算 OpenSSH SHA-256 公钥指纹的极窄无状态辅助函数（避免向 LayerMigrate 扩张明文白名单）；
//   - 三平台旧版系统钥匙串（Linux secretservice / Windows wincred / macOS keychain）受控只读桥接与 macOS 同槽位诊断；
//   - 显式授权下经注入 ports.ProcessPort 执行旧 pass 与旧 helper v1 协议的只读凭据拉取（0 os/exec）。
package legacyvault

import (
	"time"

	"github.com/wentf9/xops-cli/internal/host/vault/helper"
)

const (
	// LegacyFormatVersion 为旧离线凭据库冻结 v1 二进制容器版本号。
	LegacyFormatVersion uint16 = 1
	// LegacyMaxIDBytes 为旧版 StoreID/ItemID 单标识符字节上限。
	LegacyMaxIDBytes = 1024
	// LegacyMaxSecretBytes 为旧版单条凭据明文字节上限（64 KiB）。
	LegacyMaxSecretBytes = 64 * 1024
	// LegacyMaxMetaBytes 为旧版 vault.meta 整文件字节上限（4 KiB）。
	LegacyMaxMetaBytes = 4096
	// LegacyMaxItemBytes 为旧版单条加密条目整文件字节上限（含最大头与 16B GCM 标签）。
	LegacyMaxItemBytes = 67667
	// LegacyMaxManifestBytes 为旧版单块 XOPSMANF 清单字节上限（1 MiB）。
	LegacyMaxManifestBytes = 1 << 20
	// LegacyMaxStateBytes 为旧版维护事务 state JSON 封套字节上限（16 KiB）。
	LegacyMaxStateBytes = 16 * 1024
	// LegacyMaxEncryptions 为旧版单世代最大加密条目数上限（2^20）。
	LegacyMaxEncryptions = 1 << 20
	// LegacyCurrentBytes 为旧版 CURRENT 指针文件固定长度（80 字节）。
	LegacyCurrentBytes = 80
	// LegacyKeyFileBytes 为旧版 WrapKeyFile 模式原始密钥文件精确字节长度（32 字节）。
	LegacyKeyFileBytes = 32
	// LegacyArgon2MemoryKiB 为旧版 WrapPassword 模式固定 Argon2id 内存开销（64 MiB）。
	LegacyArgon2MemoryKiB uint32 = 65536
	// LegacyArgon2Time 为旧版 WrapPassword 模式固定 Argon2id 迭代次数。
	LegacyArgon2Time uint32 = 3
	// LegacyArgon2Threads 为旧版 WrapPassword 模式固定 Argon2id 并行度。
	LegacyArgon2Threads uint8 = 1
	// LegacyPasswordSaltBytes 为旧版 WrapPassword 模式固定盐长度（16 字节）。
	LegacyPasswordSaltBytes = 16
	// LegacyKeyFileSaltBytes 为旧版 WrapKeyFile 模式固定盐长度（32 字节）。
	LegacyKeyFileSaltBytes = 32

	// MaxPrivateKeyPEMBytes 限制 INV-F1 私钥指纹补算输入 PEM 体积上限（256 KiB）。
	MaxPrivateKeyPEMBytes = 256 * 1024

	// DefaultLegacyPassCommand 为旧版原生 pass 命令默认二进制名。
	DefaultLegacyPassCommand = "pass"
	// DefaultLegacyPassPrefix 为旧版 pass 存储条目的默认路径前缀。
	DefaultLegacyPassPrefix = "xops"
	// LegacyHelperV1ProtocolVersion 为旧版外部凭据助手协议主版本号。
	LegacyHelperV1ProtocolVersion = 1
	// DefaultLegacyProcessTimeout 为旧版 pass / helper v1 只读子进程默认超时时长。
	DefaultLegacyProcessTimeout = 15 * time.Second
	// MaxLegacyProcessOutputBytes 为旧版 pass / helper v1 子进程标准输出最大字节上限（64 KiB）。
	MaxLegacyProcessOutputBytes uint64 = 64 * 1024

	legacyPrefixLen       = 16
	legacyManifestHeader  = 18
	legacyMetaPayloadLen  = 48
	legacyDEKBytes        = 32
	legacyNonceBytes      = 12
	legacyGCMTagBytes     = 16
	legacyMinItemFileSize = 86
	legacyMaxItemHeader   = 67 + LegacyMaxIDBytes + LegacyMaxIDBytes
	legacyCurrentMagic    = "XOPSCURR"
	legacyMetaMagic       = "XOPSMETA"
	legacyItemMagic       = "XOPSITEM"
	legacyManifestMagic   = "XOPSMANF"
	legacyTxMagic         = "XOPSTXNS"
	legacyKeyFileWrapInfo = "XOps/encrypted-file/v1/key-file-wrap"
	legacyTxMACInfo       = "XOps/encrypted-file/v1/transaction-mac"
	legacyManifestDomain  = "XOps/manifest/v1"
)

// ErrLegacyProtocol 重导出外部凭据助手协议错误哨兵，供迁移调用方以 errors.Is 统一分类畸形协议帧。
var ErrLegacyProtocol = helper.ErrProtocol
