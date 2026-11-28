package legacyvault

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ManifestEntry 描述旧离线凭据库 XOPSMANF 清单块中的单条密文摘要记录（零明文）。
type ManifestEntry struct {
	ItemID   string
	FileSize uint32
	Hash     [32]byte
}

// ManifestBlock 表示单个经格式校验的旧版 XOPSMANF 分块清单。
type ManifestBlock struct {
	Index   uint32
	Entries []ManifestEntry
}

// ManifestVerifier 以流式恒定内存校验全部连续分块清单与跨块 ItemID 严格升序，并比对 ManifestRoot。
//
//xops:opaque
//xops:failclosed
type ManifestVerifier struct {
	hash           hash.Hash
	expectedBlocks uint32
	expectedItems  uint64
	blocks         uint32
	items          uint64
	lastID         string
	finished       bool
	valid          bool
}

// ParseManifestBlock 解析单个旧版 XOPSMANF 分块清单，强制校验版本号、块内 ItemID 严格升序与条目边界。
func ParseManifestBlock(data []byte) (ManifestBlock, error) {
	if len(data) < legacyManifestHeader || len(data) > LegacyMaxManifestBytes {
		return ManifestBlock{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest"))
	}
	if string(data[:8]) != legacyManifestMagic {
		return ManifestBlock{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_magic"))
	}
	if binary.BigEndian.Uint16(data[8:10]) != LegacyFormatVersion {
		return ManifestBlock{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	dec := binDecoder{b: data[10:]}
	block := ManifestBlock{Index: dec.u32()}
	count := dec.u32()
	if block.Index >= LegacyMaxEncryptions || count == 0 || uint64(count) > uint64(len(dec.b)/39) {
		return ManifestBlock{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_count"))
	}
	entries, err := decodeManifestEntries(&dec, count)
	if err != nil {
		return ManifestBlock{}, err
	}
	if err := dec.done(); err != nil {
		return ManifestBlock{}, err
	}
	block.Entries = entries
	return block, nil
}

func decodeManifestEntries(dec *binDecoder, count uint32) ([]ManifestEntry, error) {
	entries := make([]ManifestEntry, 0, int(count))
	for range count {
		entry := ManifestEntry{
			ItemID:   dec.id(),
			FileSize: dec.u32(),
		}
		copy(entry.Hash[:], dec.take(32))
		if dec.err != nil {
			return nil, dec.err
		}
		if err := validateManifestEntry(entry); err != nil {
			return nil, err
		}
		if len(entries) > 0 && entries[len(entries)-1].ItemID >= entry.ItemID {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_order"))
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func validateManifestEntry(e ManifestEntry) error {
	if err := ValidateLegacyIdentifier(e.ItemID); err != nil {
		return err
	}
	if e.FileSize < legacyMinItemFileSize || e.FileSize > LegacyMaxItemBytes {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_size"))
	}
	return nil
}

// ManifestRoot 按旧版冻结算法 SHA256("XOps/manifest/v1" || u32(len) || blockHashes...) 计算清单根摘要。
func ManifestRoot(hashes [][32]byte) ([32]byte, error) {
	if len(hashes) > LegacyMaxEncryptions {
		return [32]byte{}, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "manifest_blocks"), domi18n.Int("count", len(hashes)), domi18n.Int("limit", LegacyMaxEncryptions))
	}
	h := sha256.New()
	header := append([]byte(legacyManifestDomain), binary.BigEndian.AppendUint32(nil, uint32(len(hashes)))...)
	_, _ = h.Write(header)
	for _, sum := range hashes {
		_, _ = h.Write(sum[:])
	}
	var root [32]byte
	copy(root[:], h.Sum(nil))
	return root, nil
}

// NewManifestVerifier 固定预期分块数与条目总数并构造流式 XOPSMANF 验签器。
func NewManifestVerifier(expectedBlocks uint32, expectedItems uint64) (*ManifestVerifier, error) {
	if expectedBlocks > LegacyMaxEncryptions || expectedItems > LegacyMaxEncryptions ||
		uint64(expectedBlocks) > expectedItems || (expectedBlocks == 0 && expectedItems != 0) {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_bounds"))
	}
	h := sha256.New()
	header := append([]byte(legacyManifestDomain), binary.BigEndian.AppendUint32(nil, expectedBlocks)...)
	_, _ = h.Write(header)
	return &ManifestVerifier{
		hash:           h,
		expectedBlocks: expectedBlocks,
		expectedItems:  expectedItems,
		valid:          true,
	}, nil
}

// Add 校验下一个连续 XOPSMANF 分块并将其原始字节 SHA-256 折叠进清单根摘要。
func (v *ManifestVerifier) Add(data []byte) error {
	if v == nil || !v.valid || v.hash == nil || v.finished || v.blocks >= v.expectedBlocks {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_state"))
	}
	block, err := ParseManifestBlock(data)
	if err != nil {
		return err
	}
	if block.Index != v.blocks || (v.blocks > 0 && block.Entries[0].ItemID <= v.lastID) {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_order"))
	}
	if uint64(len(block.Entries)) > v.expectedItems-v.items {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_count"))
	}
	sum := sha256.Sum256(data)
	_, _ = v.hash.Write(sum[:])
	v.blocks++
	v.items += uint64(len(block.Entries))
	v.lastID = block.Entries[len(block.Entries)-1].ItemID
	return nil
}

// Finish 校验块数、条目总数以及最终清单根摘要与预期值完全一致。
func (v *ManifestVerifier) Finish(expectedRoot [32]byte) error {
	if v == nil || !v.valid || v.hash == nil || v.finished {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_state"))
	}
	v.finished = true
	if v.blocks != v.expectedBlocks || v.items != v.expectedItems {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_count"))
	}
	var got [32]byte
	copy(got[:], v.hash.Sum(nil))
	if got != expectedRoot {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_root"))
	}
	return nil
}
