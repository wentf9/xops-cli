// Package offline 实现基于 dirfd 沙箱与 XChaCha20-Poly1305 的离线加密凭据库适配器。
package offline

import (
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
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

//xops:failclosed
type UnlockMode string

const (
	UnlockModeUnset      UnlockMode = ""
	UnlockModePassphrase UnlockMode = "passphrase"
	UnlockModeKeyFile    UnlockMode = "key_file"
)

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

func (m UnlockMode) IsValid() bool {
	return m == UnlockModePassphrase || m == UnlockModeKeyFile
}

type KeyFileSpec struct {
	ScopedFS ports.ScopedRootFS
	RootDir  pathalg.LocalDir
	FileName pathalg.LocalRootedDest
}

func (k KeyFileSpec) IsZero() bool {
	return k.ScopedFS == nil && k.RootDir.IsZero() && k.FileName.IsZero()
}

func (k KeyFileSpec) IsValid() bool {
	return k.RootDir.IsValid() && k.FileName.IsValid()
}
