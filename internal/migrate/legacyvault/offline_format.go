package legacyvault

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// WrapSuite 标识旧离线凭据库 vault.meta 的主密钥包裹算法套件；零值 WrapSuiteInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type WrapSuite uint16

const (
	// WrapSuiteInvalid 表示未初始化或非法的包裹套件（零值失败关闭）。
	WrapSuiteInvalid WrapSuite = 0
	// WrapSuitePassword 表示 Argon2id v0x13（64 MiB, t=3, p=1）+ AES-256-GCM 包裹套件。
	WrapSuitePassword WrapSuite = 1
	// WrapSuiteKeyFile 表示 32B 密钥文件 + HKDF-SHA-256 + AES-256-GCM 包裹套件。
	WrapSuiteKeyFile WrapSuite = 2
)

// IsValid 报告包裹套件是否为受支持的旧版冻结套件。
func (s WrapSuite) IsValid() bool {
	return s == WrapSuitePassword || s == WrapSuiteKeyFile
}

// String 返回包裹套件的规范英文标识。
func (s WrapSuite) String() string {
	switch s {
	case WrapSuitePassword:
		return "password"
	case WrapSuiteKeyFile:
		return "key-file"
	default:
		return "invalid"
	}
}

// CurrentPointer 表示旧离线凭据库根目录 CURRENT（80 字节 XOPSCURR）解析结果。
type CurrentPointer struct {
	VaultID    [16]byte
	Revision   uint64
	Generation uint64
	MetaHash   [32]byte
}

// Matches 严格核对 CURRENT 指针与 revisions/<rev>/vault.meta 原始字节哈希及公开身份字段一致。
func (c CurrentPointer) Matches(metaRaw []byte, meta VaultMeta) bool {
	return c.VaultID == meta.VaultID &&
		c.Revision == meta.Revision &&
		c.Generation == meta.Generation &&
		c.MetaHash == sha256.Sum256(metaRaw)
}

// VaultMeta 表示旧离线凭据库 vault.meta（XOPSMETA）头部的公开包裹元数据（须经 AEAD 认证后才可信）。
type VaultMeta struct {
	Suite      WrapSuite
	VaultID    [16]byte
	Generation uint64
	Revision   uint64
	Salt       []byte
	Nonce      [legacyNonceBytes]byte
	StoreID    string
}

type legacyItemIdentity struct {
	vaultID    [16]byte
	generation uint64
	storeID    string
	itemID     string
}

type legacyItemHeader struct {
	identity  legacyItemIdentity
	nonce     [legacyNonceBytes]byte
	hasExpiry bool
	expiresAt time.Time
}

// ValidateLegacyIdentifier 按旧版 pkg/credential/ref.go 与 format/codec.go 冻结契约校验 StoreID/ItemID。
func ValidateLegacyIdentifier(s string) error {
	if len(s) == 0 || len(s) > LegacyMaxIDBytes {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "identifier"))
	}
	if strings.TrimSpace(s) == "" || strings.ContainsAny(s, "/\\ \t\r\n\x00") {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "identifier"))
	}
	return nil
}

// ItemFilename 计算旧离线凭据库条目文件名 lowercase_hex(SHA256(itemID)) + ".enc"（仅哈希 itemID）。
func ItemFilename(itemID string) (string, error) {
	if err := ValidateLegacyIdentifier(itemID); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(itemID))
	return hex.EncodeToString(sum[:]) + ".enc", nil
}

// ParseCurrent 严格校验并解析 80 字节旧版 CURRENT（XOPSCURR）指针文件。
func ParseCurrent(data []byte) (CurrentPointer, error) {
	header, payload, err := splitContainer(data, legacyCurrentMagic, LegacyCurrentBytes)
	if err != nil {
		return CurrentPointer{}, err
	}
	if len(header) != LegacyCurrentBytes || len(payload) != 0 {
		return CurrentPointer{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "current"))
	}
	dec := binDecoder{b: header[legacyPrefixLen:]}
	var cur CurrentPointer
	copy(cur.VaultID[:], dec.take(16))
	cur.Revision = dec.u64()
	cur.Generation = dec.u64()
	copy(cur.MetaHash[:], dec.take(32))
	if err := dec.done(); err != nil {
		return CurrentPointer{}, err
	}
	if cur.Revision == 0 || cur.Generation == 0 {
		return CurrentPointer{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "current"))
	}
	return cur, nil
}

// ParseMeta 在执行任何 KDF 计算前有界校验并解析旧版 vault.meta（XOPSMETA）头部元数据。
func ParseMeta(data []byte) (VaultMeta, error) {
	header, payload, err := splitContainer(data, legacyMetaMagic, LegacyMaxMetaBytes)
	if err != nil {
		return VaultMeta{}, err
	}
	if len(payload) != legacyMetaPayloadLen {
		return VaultMeta{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineMetaDecode)
	}
	dec := binDecoder{b: header[legacyPrefixLen:]}
	meta, memory, iterations, parallel, err := decodeMetaFields(&dec)
	if err != nil {
		return VaultMeta{}, err
	}
	if err := validateMetaFields(meta, memory, iterations, parallel); err != nil {
		return VaultMeta{}, err
	}
	return meta, nil
}

func decodeMetaFields(dec *binDecoder) (VaultMeta, uint32, uint32, uint8, error) {
	meta := VaultMeta{Suite: WrapSuite(dec.u16())}
	itemSuite := dec.u16()
	if dec.err != nil {
		return VaultMeta{}, 0, 0, 0, dec.err
	}
	if itemSuite != 1 {
		return VaultMeta{}, 0, 0, 0, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	copy(meta.VaultID[:], dec.take(16))
	meta.Generation = dec.u64()
	meta.Revision = dec.u64()
	memory := dec.u32()
	iterations := dec.u32()
	parallel := dec.u8()
	saltLen := int(dec.u8())
	if saltLen != LegacyPasswordSaltBytes && saltLen != LegacyKeyFileSaltBytes {
		return VaultMeta{}, 0, 0, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "salt"))
	}
	meta.Salt = append([]byte(nil), dec.take(saltLen)...)
	copy(meta.Nonce[:], dec.take(legacyNonceBytes))
	meta.StoreID = dec.id()
	if err := dec.done(); err != nil {
		return VaultMeta{}, 0, 0, 0, err
	}
	return meta, memory, iterations, parallel, nil
}

func validateMetaFields(meta VaultMeta, memory, iterations uint32, parallel uint8) error {
	if !meta.Suite.IsValid() {
		return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	wantSalt := LegacyPasswordSaltBytes
	if meta.Suite == WrapSuiteKeyFile {
		wantSalt = LegacyKeyFileSaltBytes
	}
	if len(meta.Salt) != wantSalt || meta.Generation == 0 || meta.Revision == 0 {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "meta"))
	}
	if err := ValidateLegacyIdentifier(meta.StoreID); err != nil {
		return err
	}
	if !validMetaKDFParams(meta.Suite, memory, iterations, parallel) {
		return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	return nil
}

func validMetaKDFParams(suite WrapSuite, memory, iterations uint32, parallel uint8) bool {
	if suite == WrapSuitePassword {
		return memory == LegacyArgon2MemoryKiB && iterations == LegacyArgon2Time && parallel == LegacyArgon2Threads
	}
	return suite == WrapSuiteKeyFile && memory == 0 && iterations == 0 && parallel == 0
}

func parseItemHeaderBytes(header []byte) (legacyItemHeader, error) {
	dec := binDecoder{b: header[legacyPrefixLen:]}
	suite := dec.u16()
	if dec.err != nil {
		return legacyItemHeader{}, dec.err
	}
	if suite != 1 {
		return legacyItemHeader{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	var out legacyItemHeader
	copy(out.identity.vaultID[:], dec.take(16))
	out.identity.generation = dec.u64()
	copy(out.nonce[:], dec.take(legacyNonceBytes))
	flag := dec.u8()
	expNano := int64(dec.u64())
	if flag > 1 || (flag == 0 && expNano != 0) {
		return legacyItemHeader{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "expires_at"))
	}
	if flag == 1 {
		out.hasExpiry = true
		out.expiresAt = time.Unix(0, expNano).UTC()
	}
	out.identity.storeID = dec.id()
	out.identity.itemID = dec.id()
	if err := dec.done(); err != nil {
		return legacyItemHeader{}, err
	}
	if err := validateItemIdentity(out.identity); err != nil {
		return legacyItemHeader{}, err
	}
	return out, nil
}

func validateItemIdentity(id legacyItemIdentity) error {
	if id.generation == 0 {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "generation"))
	}
	if err := ValidateLegacyIdentifier(id.storeID); err != nil {
		return err
	}
	return ValidateLegacyIdentifier(id.itemID)
}

func appendLP(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...)
}

func splitContainer(data []byte, magic string, maxBytes int) (header, payload []byte, err error) {
	if len(data) < legacyPrefixLen || len(data) > maxBytes {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "container_size"))
	}
	if string(data[:8]) != magic {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "magic"))
	}
	if binary.BigEndian.Uint16(data[8:10]) != LegacyFormatVersion {
		return nil, nil, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	hLen := int(binary.BigEndian.Uint16(data[10:12]))
	pLen := uint64(binary.BigEndian.Uint32(data[12:16]))
	if hLen < legacyPrefixLen || hLen > len(data) || pLen != uint64(len(data)-hLen) {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "container_header"))
	}
	return data[:hLen], data[hLen:], nil
}

type binDecoder struct {
	b   []byte
	err error
}

func (d *binDecoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.b) {
		d.err = i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "truncated"))
		return nil
	}
	out := d.b[:n]
	d.b = d.b[n:]
	return out
}

func (d *binDecoder) u8() uint8 {
	raw := d.take(1)
	if raw == nil {
		return 0
	}
	return raw[0]
}

func (d *binDecoder) u16() uint16 {
	raw := d.take(2)
	if raw == nil {
		return 0
	}
	return binary.BigEndian.Uint16(raw)
}

func (d *binDecoder) u32() uint32 {
	raw := d.take(4)
	if raw == nil {
		return 0
	}
	return binary.BigEndian.Uint32(raw)
}

func (d *binDecoder) u64() uint64 {
	raw := d.take(8)
	if raw == nil {
		return 0
	}
	return binary.BigEndian.Uint64(raw)
}

func (d *binDecoder) id() string {
	n := int(d.u16())
	if n > LegacyMaxIDBytes {
		d.err = i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "identifier"))
		return ""
	}
	return string(d.take(n))
}

func (d *binDecoder) done() error {
	if d.err != nil {
		return d.err
	}
	if len(d.b) != 0 {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "trailing_bytes"))
	}
	return nil
}
