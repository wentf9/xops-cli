package offline

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"slices"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultMetaWire struct {
	FormatVersion int      `json:"format_version"`
	KDF           string   `json:"kdf"`
	KDFTime       uint32   `json:"kdf_time,omitzero"`
	KDFMemoryKiB  uint32   `json:"kdf_memory_kib,omitzero"`
	KDFThreads    uint8    `json:"kdf_threads,omitzero"`
	SaltB64       string   `json:"salt_b64"`
	WrapNonceB64  string   `json:"wrap_nonce_b64"`
	WrappedDEKB64 string   `json:"wrapped_dek_b64"`
	Stores        []string `json:"stores"`
	Generation    uint64   `json:"generation,omitzero"`
	DEKKeyID      string   `json:"dek_key_id,omitzero"`
	ItemsDir      string   `json:"items_dir,omitzero"`
}

type parsedVaultMeta struct {
	kdf        string
	params     helper.Argon2idParams
	salt       []byte
	wrapNonce  []byte
	wrappedDEK []byte
	stores     []string
	generation uint64
	dekKeyID   string
	itemsDir   string
}

func (m parsedVaultMeta) activeItemsDir() string {
	if m.itemsDir != "" {
		return m.itemsDir
	}
	return itemsDirNameForGen(m.generation)
}

func (m parsedVaultMeta) wrapFingerprint() [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("xops.vault.offline.v2.wrap_fp:"))
	writeHashLenPrefixed(h, []byte(m.kdf))
	var kdfParamsBuf [9]byte
	binary.BigEndian.PutUint32(kdfParamsBuf[0:4], m.params.TimeCost())
	binary.BigEndian.PutUint32(kdfParamsBuf[4:8], m.params.MemoryKiB())
	kdfParamsBuf[8] = m.params.Threads()
	writeHashLenPrefixed(h, kdfParamsBuf[:])
	writeHashLenPrefixed(h, m.salt)
	writeHashLenPrefixed(h, m.wrapNonce)
	writeHashLenPrefixed(h, m.wrappedDEK)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (m parsedVaultMeta) sessionCacheDEKKeyID(epoch uint64) string {
	h := sha256.New()
	_, _ = h.Write([]byte(dekKeyIDDomainSep))
	writeHashLenPrefixed(h, []byte(m.dekKeyID))
	writeHashLenPrefixed(h, []byte(m.activeItemsDir()))
	fp := m.wrapFingerprint()
	writeHashLenPrefixed(h, fp[:])
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], epoch)
	writeHashLenPrefixed(h, epochBuf[:])
	var storeCountBuf [8]byte
	binary.BigEndian.PutUint64(storeCountBuf[:], uint64(len(m.stores)))
	writeHashLenPrefixed(h, storeCountBuf[:])
	for _, s := range m.stores {
		writeHashLenPrefixed(h, []byte(s))
	}
	return "fp-" + hex.EncodeToString(h.Sum(nil))
}

func (m parsedVaultMeta) session() vaultSession {
	return vaultSession{
		gen:             m.generation,
		dekKeyID:        m.dekKeyID,
		itemsDir:        m.activeItemsDir(),
		metaFingerprint: m.wrapFingerprint(),
	}
}

func (m parsedVaultMeta) matchesMetaIdentity(other parsedVaultMeta) bool {
	return m.generation == other.generation &&
		m.dekKeyID == other.dekKeyID &&
		m.activeItemsDir() == other.activeItemsDir() &&
		m.params == other.params &&
		slices.Equal(m.stores, other.stores) &&
		m.wrapFingerprint() == other.wrapFingerprint()
}

func writeHashLenPrefixed(w interface{ Write([]byte) (int, error) }, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(b)
}

type vaultItemWire struct {
	FormatVersion int    `json:"format_version"`
	Ref           string `json:"ref"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

type parsedVaultItem struct {
	nonce      []byte
	ciphertext []byte
}

func encodeVaultMeta(m parsedVaultMeta) ([]byte, error) {
	if m.dekKeyID != "" && !isValidMetaASCIIToken(m.dekKeyID) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "dek_key_id"))
	}
	if m.itemsDir != "" && !isValidCustomItemsDirName(m.itemsDir, m.generation) {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "items_dir"))
	}
	wire := vaultMetaWire{
		FormatVersion: vaultFormatVersion,
		KDF:           m.kdf,
		SaltB64:       base64.StdEncoding.EncodeToString(m.salt),
		WrapNonceB64:  base64.StdEncoding.EncodeToString(m.wrapNonce),
		WrappedDEKB64: base64.StdEncoding.EncodeToString(m.wrappedDEK),
		Stores:        slices.Clone(m.stores),
		Generation:    m.generation,
		DEKKeyID:      m.dekKeyID,
		ItemsDir:      m.itemsDir,
	}
	switch m.kdf {
	case kdfArgon2id:
		if len(m.salt) != vaultSaltBytes || !m.params.IsValid() {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "kdf"))
		}
		wire.KDFTime = m.params.TimeCost()
		wire.KDFMemoryKiB = m.params.MemoryKiB()
		wire.KDFThreads = m.params.Threads()
	case kdfHKDFSHA256:
		if len(m.salt) != hkdfSaltBytes {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "salt"))
		}
	default:
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	return jsonv2.Marshal(wire, jsonv2.Deterministic(true))
}

func decodeVaultMeta(raw []byte) (parsedVaultMeta, error) {
	var wire vaultMetaWire
	if err := jsonv2.Unmarshal(raw, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return parsedVaultMeta{}, i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostVaultOfflineMetaDecode)
	}
	if wire.FormatVersion != vaultFormatVersion {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	params, wantSaltLen, err := decodeMetaKDFParams(wire)
	if err != nil {
		return parsedVaultMeta{}, err
	}
	saltSlice, err := base64.StdEncoding.DecodeString(wire.SaltB64)
	if err != nil || len(saltSlice) != wantSaltLen {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "salt"))
	}
	nonce, err := base64.StdEncoding.DecodeString(wire.WrapNonceB64)
	if err != nil || len(nonce) != vaultNonceBytes {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "wrap_nonce"))
	}
	wrapped, err := base64.StdEncoding.DecodeString(wire.WrappedDEKB64)
	if err != nil || len(wrapped) < vaultDEKBytes+16 {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "wrapped_dek"))
	}
	if wire.DEKKeyID != "" && !isValidMetaASCIIToken(wire.DEKKeyID) {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "dek_key_id"))
	}
	if wire.ItemsDir != "" && !isValidCustomItemsDirName(wire.ItemsDir, wire.Generation) {
		return parsedVaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "items_dir"))
	}
	stores := slices.Clone(wire.Stores)
	if len(stores) == 0 {
		stores = []string{defaultStoreName}
	}
	return parsedVaultMeta{
		kdf:        wire.KDF,
		params:     params,
		salt:       saltSlice,
		wrapNonce:  nonce,
		wrappedDEK: wrapped,
		stores:     stores,
		generation: wire.Generation,
		dekKeyID:   wire.DEKKeyID,
		itemsDir:   wire.ItemsDir,
	}, nil
}

func decodeMetaKDFParams(wire vaultMetaWire) (helper.Argon2idParams, int, error) {
	var zeroParams helper.Argon2idParams
	switch wire.KDF {
	case kdfArgon2id:
		params, err := helper.NewArgon2idParams(wire.KDFTime, wire.KDFMemoryKiB, wire.KDFThreads)
		if err != nil {
			return zeroParams, 0, domi18n.WrapSentinel(ports.ErrCorruptData, err)
		}
		return params, vaultSaltBytes, nil
	case kdfHKDFSHA256:
		if wire.KDFTime != 0 || wire.KDFMemoryKiB != 0 || wire.KDFThreads != 0 {
			return zeroParams, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "kdf_params"))
		}
		return zeroParams, hkdfSaltBytes, nil
	default:
		return zeroParams, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
}

func encodeVaultItem(ref secret.Ref, nonce, ciphertext []byte) ([]byte, error) {
	wire := vaultItemWire{
		FormatVersion: vaultFormatVersion,
		Ref:           ref.String(),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}
	return jsonv2.Marshal(wire, jsonv2.Deterministic(true))
}

func decodeVaultItem(raw []byte, wantRef secret.Ref) (parsedVaultItem, error) {
	ref, item, err := decodeVaultItemAnyRef(raw)
	if err != nil {
		return parsedVaultItem{}, err
	}
	if ref.String() != wantRef.String() {
		return parsedVaultItem{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ref"))
	}
	return item, nil
}

func decodeVaultItemAnyRef(raw []byte) (secret.Ref, parsedVaultItem, error) {
	var zeroRef secret.Ref
	var wire vaultItemWire
	if err := jsonv2.Unmarshal(raw, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return zeroRef, parsedVaultItem{}, i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostVaultOfflineItemDecode)
	}
	if wire.FormatVersion != vaultFormatVersion {
		return zeroRef, parsedVaultItem{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "format_version"))
	}
	ref, err := secret.ParseRef(wire.Ref)
	if err != nil {
		return zeroRef, parsedVaultItem{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ref"))
	}
	nonce, err := base64.StdEncoding.DecodeString(wire.NonceB64)
	if err != nil || len(nonce) != vaultNonceBytes {
		return zeroRef, parsedVaultItem{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "nonce"))
	}
	ct, err := base64.StdEncoding.DecodeString(wire.CiphertextB64)
	if err != nil || len(ct) < 16 {
		return zeroRef, parsedVaultItem{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ciphertext"))
	}
	return ref, parsedVaultItem{nonce: nonce, ciphertext: ct}, nil
}

func isValidMetaASCIIToken(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 {
		return false
	}
	for i := range len(raw) {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return false
		}
	}
	return true
}

func metaDest() (pathalg.LocalRootedDest, error) {
	return pathalg.ParseLocalRootedDest(vaultMetaFileName)
}

const customItemsDirHexLen = 16

func itemsDirNameForGen(gen uint64) string {
	if gen == 0 {
		return vaultItemsDirName
	}
	return genItemsDirPrefix + strconv.FormatUint(gen, 10)
}

func itemsDirNameForGenSlot(gen uint64, txHex string) string {
	return genItemsDirPrefix + strconv.FormatUint(gen, 10) + "-" + txHex
}

func isValidCustomItemsDirName(raw string, gen uint64) bool {
	prefix := genItemsDirPrefix + strconv.FormatUint(gen, 10) + "-"
	if !strings.HasPrefix(raw, prefix) {
		return false
	}
	suffix := raw[len(prefix):]
	if len(suffix) != customItemsDirHexLen {
		return false
	}
	for i := range len(suffix) {
		c := suffix[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func itemAAD(gen uint64, ref secret.Ref) []byte {
	if gen == 0 {
		return []byte(itemAADPrefix + ref.String())
	}
	return []byte(itemAADPrefix + "gen-" + strconv.FormatUint(gen, 10) + ":" + ref.String())
}

// itemFileNameForRef 将大小写敏感的 (store, item) 映射为固定长度纯小写十六进制 SHA-256 文件名。
func itemFileNameForRef(ref secret.Ref) string {
	h := sha256.New()
	_, _ = h.Write([]byte(ref.Store()))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ref.Item()))
	return hex.EncodeToString(h.Sum(nil)) + ".enc"
}

func itemDestForRefDir(itemsDir string, ref secret.Ref) (pathalg.LocalRootedDest, pathalg.LocalRootedDest, error) {
	var zero pathalg.LocalRootedDest
	dir, err := pathalg.ParseLocalRootedDest(itemsDir)
	if err != nil {
		return zero, zero, err
	}
	file, err := dir.JoinComponent(itemFileNameForRef(ref))
	if err != nil {
		return zero, zero, err
	}
	return dir, file, nil
}
