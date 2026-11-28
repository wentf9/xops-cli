package legacyvault

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type legacyTxEndpoint struct {
	vaultID      [16]byte
	storeID      string
	revision     uint64
	generation   uint64
	metaHash     [32]byte
	manifestRoot [32]byte
	itemCount    uint64
}

type legacyCommitTx struct {
	operationID      [16]byte
	operation        byte
	stage            byte
	source           legacyTxEndpoint
	target           legacyTxEndpoint
	cleanupRevisions []uint64
}

type legacyStateEnvelope struct {
	Payload   string `json:"payload"`
	SourceMAC string `json:"source_mac"`
	TargetMAC string `json:"target_mac"`
}

// verifyOptionalCommitManifest 在 revisions/<rev>/commit 存在时以 100% 只读方式验签 state 目标 MAC
// 与全部 target-NNNNNNNN.manifest（XOPSMANF）分块清单；若 commit 目录不存在则返回 (false, 0, nil)。
func verifyOptionalCommitManifest(
	root ports.RootHandle,
	revDir pathalg.LocalRootedDest,
	cur CurrentPointer,
	meta VaultMeta,
	dek []byte,
) (verified bool, itemCount uint64, err error) {
	commitDir, err := revDir.JoinComponent("commit")
	if err != nil {
		return false, 0, err
	}
	info, err := root.Lstat(commitDir)
	if errors.Is(err, ports.ErrNotFound) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	if info.IsSymlink() {
		return false, 0, i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", commitDir.String()))
	}
	if !info.IsDir() {
		return false, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostPathNotDir, i18n.BoundStr("path", commitDir.String()))
	}
	tx, err := loadAndVerifyCommitState(root, commitDir, cur, meta, dek)
	if err != nil {
		return false, 0, err
	}
	if err := verifyManifestBlocksInDir(root, commitDir, "target", tx.target.manifestRoot, tx.target.itemCount); err != nil {
		return false, 0, err
	}
	return true, tx.target.itemCount, nil
}

func loadAndVerifyCommitState(
	root ports.RootHandle,
	commitDir pathalg.LocalRootedDest,
	cur CurrentPointer,
	meta VaultMeta,
	dek []byte,
) (legacyCommitTx, error) {
	stateDest, err := commitDir.JoinComponent("state")
	if err != nil {
		return legacyCommitTx{}, err
	}
	limits, err := ports.NewReadLimits(LegacyMaxStateBytes)
	if err != nil {
		return legacyCommitTx{}, err
	}
	raw, err := root.ReadAllBounded(stateDest, limits)
	if err != nil {
		return legacyCommitTx{}, err
	}
	return openCommitTargetState(raw, dek, cur, meta.StoreID)
}

func openCommitTargetState(raw, dek []byte, cur CurrentPointer, storeID string) (legacyCommitTx, error) {
	payload, targetMAC, err := parseStateEnvelope(raw)
	if err != nil {
		return legacyCommitTx{}, err
	}
	tx, err := parseTransactionPayload(payload)
	if err != nil {
		return legacyCommitTx{}, err
	}
	if err := verifyTransactionTargetMAC(tx.target, dek, payload, targetMAC); err != nil {
		return legacyCommitTx{}, err
	}
	if tx.target.vaultID != cur.VaultID || tx.target.storeID != storeID ||
		tx.target.revision != cur.Revision || tx.target.generation != cur.Generation ||
		tx.target.metaHash != cur.MetaHash {
		return legacyCommitTx{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "commit_target"))
	}
	return tx, nil
}

func parseStateEnvelope(raw []byte) (payload, targetMAC []byte, err error) {
	if len(raw) == 0 || len(raw) > LegacyMaxStateBytes {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "commit_state"))
	}
	var env legacyStateEnvelope
	if err := jsonv2.Unmarshal(raw, &env, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "commit_state"))
	}
	if env.Payload == "" || env.TargetMAC == "" {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "commit_state"))
	}
	payload, err = base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(payload) == 0 {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "commit_payload"))
	}
	if env.SourceMAC != "" {
		srcMAC, sErr := base64.StdEncoding.DecodeString(env.SourceMAC)
		if sErr != nil || len(srcMAC) != 32 {
			return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "source_mac"))
		}
	}
	targetMAC, err = base64.StdEncoding.DecodeString(env.TargetMAC)
	if err != nil || len(targetMAC) != 32 {
		return nil, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "target_mac"))
	}
	return payload, targetMAC, nil
}

func parseTransactionPayload(b []byte) (legacyCommitTx, error) {
	if len(b) < 10 || string(b[:8]) != legacyTxMagic {
		return legacyCommitTx{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "tx_magic"))
	}
	if binary.BigEndian.Uint16(b[8:10]) != LegacyFormatVersion {
		return legacyCommitTx{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	dec := binDecoder{b: b[10:]}
	tx := decodeTxHeader(&dec)
	if err := decodeTxCleanupRevs(&dec, &tx); err != nil {
		return legacyCommitTx{}, err
	}
	if err := dec.done(); err != nil {
		return legacyCommitTx{}, err
	}
	if err := validateCommitTx(tx); err != nil {
		return legacyCommitTx{}, err
	}
	return tx, nil
}

func decodeTxHeader(dec *binDecoder) legacyCommitTx {
	var tx legacyCommitTx
	copy(tx.operationID[:], dec.take(16))
	tx.operation = dec.u8()
	tx.stage = dec.u8()
	copy(tx.source.vaultID[:], dec.take(16))
	copy(tx.target.vaultID[:], dec.take(16))
	tx.source.storeID = dec.id()
	tx.target.storeID = dec.id()
	tx.source.revision = dec.u64()
	tx.target.revision = dec.u64()
	tx.source.generation = dec.u64()
	tx.target.generation = dec.u64()
	copy(tx.source.metaHash[:], dec.take(32))
	copy(tx.target.metaHash[:], dec.take(32))
	copy(tx.source.manifestRoot[:], dec.take(32))
	copy(tx.target.manifestRoot[:], dec.take(32))
	tx.source.itemCount = dec.u64()
	tx.target.itemCount = dec.u64()
	return tx
}

func decodeTxCleanupRevs(dec *binDecoder, tx *legacyCommitTx) error {
	count := int(dec.u16())
	if dec.err != nil {
		return dec.err
	}
	if count > 256 || count > len(dec.b)/8 {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "cleanup_revisions"))
	}
	tx.cleanupRevisions = make([]uint64, count)
	for i := range tx.cleanupRevisions {
		tx.cleanupRevisions[i] = dec.u64()
	}
	return dec.err
}

func validateCommitTx(tx legacyCommitTx) error {
	// 旧版 Operation 有效区间 1..6（OpInit..OpPrune），Stage 有效区间 1..6（Prepared..CleanupPending）。
	if tx.operation < 1 || tx.operation > 6 || tx.stage < 1 || tx.stage > 6 {
		return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
	if tx.operationID == ([16]byte{}) {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "operation_id"))
	}
	if tx.target.revision == 0 || tx.target.generation == 0 || tx.target.itemCount > LegacyMaxEncryptions {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "tx_target"))
	}
	return ValidateLegacyIdentifier(tx.target.storeID)
}

func verifyTransactionTargetMAC(ep legacyTxEndpoint, dek, payload, wantMAC []byte) error {
	if len(dek) != legacyDEKBytes {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "dek"))
	}
	info := appendLP(nil, legacyTxMACInfo)
	info = appendLP(info, ep.storeID)
	info = binary.BigEndian.AppendUint64(info, ep.generation)
	macKey, err := hkdf.Key(sha256.New, dek, ep.vaultID[:], string(info), legacyDEKBytes)
	if err != nil {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineAEADFailed)
	}
	defer clear(macKey)
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write(payload)
	if !hmac.Equal(wantMAC, mac.Sum(nil)) {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineAEADFailed)
	}
	return nil
}

func verifyManifestBlocksInDir(
	root ports.RootHandle,
	dir pathalg.LocalRootedDest,
	prefix string,
	expectedRoot [32]byte,
	expectedItems uint64,
) error {
	entries, err := root.ReadDir(algebraic.Some(dir))
	if err != nil {
		return err
	}
	count, err := countSequentialManifestBlocks(entries, prefix)
	if err != nil {
		return err
	}
	verifier, err := NewManifestVerifier(count, expectedItems)
	if err != nil {
		return err
	}
	limits, err := ports.NewReadLimits(LegacyMaxManifestBytes)
	if err != nil {
		return err
	}
	for idx := range count {
		blockDest, err := dir.JoinComponent(fmt.Sprintf("%s-%08d.manifest", prefix, idx))
		if err != nil {
			return err
		}
		raw, err := root.ReadAllBounded(blockDest, limits)
		if err != nil {
			return err
		}
		if err := verifier.Add(raw); err != nil {
			return err
		}
	}
	return verifier.Finish(expectedRoot)
}

func countSequentialManifestBlocks(entries []ports.LocalDirEntry, prefix string) (uint32, error) {
	var count uint32
	var maxIdx uint64
	matchPrefix := prefix + "-"
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, matchPrefix) {
			continue
		}
		if entry.IsSymlink() {
			return 0, i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", name))
		}
		if !entry.IsRegular() || !strings.HasSuffix(name, ".manifest") {
			return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_name"))
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(name, matchPrefix), ".manifest")
		idx, err := strconv.ParseUint(numStr, 10, 32)
		if err != nil || fmt.Sprintf("%08d", idx) != numStr || idx >= LegacyMaxEncryptions {
			return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_name"))
		}
		count++
		if idx > maxIdx {
			maxIdx = idx
		}
	}
	if count > 0 && maxIdx != uint64(count-1) {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "manifest_sequence"))
	}
	return count, nil
}
