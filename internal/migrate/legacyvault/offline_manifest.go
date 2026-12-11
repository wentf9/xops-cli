package legacyvault

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ManifestEntry struct {
	ItemID   string
	FileSize uint32
	Hash     [32]byte
}

type ManifestBlock struct {
	Index   uint32
	Entries []ManifestEntry
}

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

func ManifestRoot(hashes [][32]byte) ([32]byte, error) {
	if len(hashes) > LegacyMaxEncryptions {
		return [32]byte{}, domi18n.EF(
			ports.ErrLimitExceeded,
			domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "manifest_blocks"),
			domi18n.Int("count", len(hashes)),
			domi18n.Int("limit", LegacyMaxEncryptions),
		)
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
