// Package legacyvault 为迁移层提供旧离线凭据库无锁只读解密、加密私钥指纹补算、三平台旧钥匙串与 pass/helper v1 只读桥接。
package legacyvault

import (
	"time"

	"github.com/wentf9/xops-cli/internal/host/vault/helper"
)

const (
	LegacyFormatVersion     uint16 = 1
	LegacyMaxIDBytes               = 1024
	LegacyMaxSecretBytes           = 64 * 1024
	LegacyMaxMetaBytes             = 4096
	LegacyMaxItemBytes             = legacyMaxItemHeader + LegacyMaxSecretBytes + legacyGCMTagBytes
	LegacyMaxManifestBytes         = 1 << 20
	LegacyMaxStateBytes            = 16 * 1024
	LegacyMaxEncryptions           = 1 << 20
	LegacyCurrentBytes             = 80
	LegacyKeyFileBytes             = 32
	LegacyArgon2MemoryKiB   uint32 = 65536
	LegacyArgon2Time        uint32 = 3
	LegacyArgon2Threads     uint8  = 1
	LegacyPasswordSaltBytes        = 16
	LegacyKeyFileSaltBytes         = 32

	MaxPrivateKeyPEMBytes = 256 * 1024

	DefaultLegacyPassCommand             = "pass"
	DefaultLegacyPassPrefix              = "xops"
	LegacyHelperV1ProtocolVersion        = 1
	DefaultLegacyProcessTimeout          = 15 * time.Second
	MaxLegacyProcessOutputBytes   uint64 = 64 * 1024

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

var ErrLegacyProtocol = helper.ErrProtocol
