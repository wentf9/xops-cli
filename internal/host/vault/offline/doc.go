// Package offline 实现 XOps v2 离线加密 dirfd 凭据库适配器（ADR-007 / ADR-011 / ADR-016 / ADR-018）。
//
// 核心安全与架构特性：
//   - 双 KDF 算法栈：支持主口令 Argon2id（默认 3 轮 / 64 MiB / 1 线程，支持隔离 KDF 子进程派生）
//     与 32 字节私密密钥文件 HKDF-SHA-256（kdf="hkdf-sha256"，32B 随机盐 + 域分离 info），
//     均派生 32B KEK 并以 XChaCha20-Poly1305 加解包随机 32B DEK；条目正文格式保持一致；
//   - 确定性运行期管控：支持可注入 ports.Clock 驱动 unlock_idle_ttl 自动锁库清零内存 AEAD、
//     只读保护（ReadOnly）与解锁超时绑定（UnlockTimeout），零裸 time.Now、零 time.Sleep；
//   - 零 v1 兼容/迁移代码：采用全新版本化 v2 格式（format_version=2）；
//   - 物理存储：100% 经由注入的 ports.ScopedRootFS（core/osfs *os.Root）、旁路文件锁（<name>.lock）
//     与句柄级原子私密文件校验原语（osfs.ReadVerifiedPrivateFile）完成，零裸 OS 文件调用；
//   - 零 unsafe / 零 reflect：确保 secrettaint/sinks_vault.go 的私有 cipher.AEAD 字段静态信任链完好无损。
package offline

import (
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// KeyFileBytes 为 key_file 解锁模式要求的原始密钥文件精确字节长度（32 字节 / 256 位）。
	KeyFileBytes = 32

	vaultFormatVersion               = 2
	vaultMetaFileName                = "vault.meta.json"
	vaultItemsDirName                = "items"
	vaultDirPerm         fs.FileMode = 0o700
	vaultFilePerm        fs.FileMode = 0o600
	vaultMetaMaxBytes    int64       = 64 * 1024
	vaultItemMaxBytes    int64       = 1 << 20
	keyFileMaxBytes      int64       = 4096
	vaultSaltBytes                   = 16
	hkdfSaltBytes                    = 32
	vaultDEKBytes                    = 32
	vaultNonceBytes                  = 24
	kdfArgon2id                      = "argon2id"
	kdfHKDFSHA256                    = "hkdf-sha256"
	hkdfInfoKeyFileKEK               = "xops.vault.offline.v2.key_file.kek"
	dekAAD                           = "xops-vault-v2:dek"
	itemAADPrefix                    = "xops-vault-v2:item:"
	defaultStoreName                 = "offline"
	reencryptStagePrefix             = ".reencrypt-"
	genItemsDirPrefix                = "items-gen-"
	dekKeyIDDomainSep                = "xops.vault.offline.v2.dek_key_id:"
)

// UnlockMode 表示离线凭据库的解锁方式枚举（ADR-018）；零值 UnlockModeUnset 恒无效，
// 仅在构造 Spec 中允许省略并向后兼容归一化为 UnlockModePassphrase。
//
//xops:failclosed
type UnlockMode string

const (
	// UnlockModeUnset 表示未显式指定解锁模式（零值失败关闭）。
	UnlockModeUnset UnlockMode = ""
	// UnlockModePassphrase 表示主口令 Argon2id 解锁模式。
	UnlockModePassphrase UnlockMode = "passphrase"
	// UnlockModeKeyFile 表示 32 字节私密密钥文件 HKDF-SHA-256 解锁模式。
	UnlockModeKeyFile UnlockMode = "key_file"
)

// ParseUnlockMode 校验并解析规范解锁模式字符串（仅接受 "passphrase" 或 "key_file"）。
func ParseUnlockMode(raw string) (UnlockMode, error) {
	switch strings.TrimSpace(raw) {
	case string(UnlockModePassphrase):
		return UnlockModePassphrase, nil
	case string(UnlockModeKeyFile):
		return UnlockModeKeyFile, nil
	default:
		return UnlockModeUnset, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "unlock_mode"))
	}
}

// IsValid 报告解锁模式是否为已登记的合法非零值。
func (m UnlockMode) IsValid() bool {
	return m == UnlockModePassphrase || m == UnlockModeKeyFile
}

// KeyFileSpec 描述经组合根拆解后的 32 字节私密密钥文件沙箱位置（ADR-018）：
// 通过 ScopedRootFS 打开 RootDir 后以 osfs.ReadVerifiedPrivateFile 原子校验读取相对路径 FileName。
type KeyFileSpec struct {
	// ScopedFS 可选：为空时默认复用 Spec.ScopedFS。
	ScopedFS ports.ScopedRootFS
	// RootDir 为密钥文件所在的受控父目录（如 ~/.xops）。
	RootDir pathalg.LocalDir
	// FileName 为 RootDir 内的相对私密文件名（如 vault.key）。
	FileName pathalg.LocalRootedDest
}

// IsZero 报告 KeyFileSpec 是否所有字段均为零值（用于检测 passphrase 与 key_file 混配）。
func (k KeyFileSpec) IsZero() bool {
	return k.ScopedFS == nil && k.RootDir.IsZero() && k.FileName.IsZero()
}

// IsValid 报告 KeyFileSpec 是否同时携带合法父目录与合法相对文件名。
func (k KeyFileSpec) IsValid() bool {
	return k.RootDir.IsValid() && k.FileName.IsValid()
}
