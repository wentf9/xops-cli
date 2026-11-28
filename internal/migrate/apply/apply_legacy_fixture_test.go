package apply_test

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

// 摘自 feat/openssh-compatibility 冻结向量（与 legacyvault/offline_format_test.go 一致），
// 供 apply 外置测试零额外三方依赖验证真实 Argon2id WrapPassword=1 旧离线库端到端迁移。
const (
	goldenMetaPasswordHex = "584f50534d455441000100630000003000010001000102030405060708090a0b0c0d0e0f00000000000000010000000000000001000100000000000301107075626c69632d746573742d73616c74000102030405060708090a0b00076f66666c696e659af68c04d0ad7ef53b6e431b0b226d9a20e6d345e7849d1c84107a3f91cafb249ed2ae916bbe252d0f8065b377da7883"
	goldenPasswordStr     = "public-test-password-only"
	goldenSecretStr       = "public server password"
	goldenItemID          = "0123456789abcdef0123456789abcdef"
	goldenItemHex         = "584f50534954454d0001006a000000260001000102030405060708090a0b0c0d0e0f0000000000000001000102030405060708090a0b00000000000000000000076f66666c696e65002030313233343536373839616263646566303132333435363738396162636465663777b477ac86e268e833e1eec3c9080cf0a5f05b821f10cf091076e69f2730fbee9b7d7642fa"
)

type legacyOfflineItemSpec struct {
	id        string
	value     string
	expiresAt *time.Time
}

func mustHex(t *testing.T, raw string) []byte {
	t.Helper()
	b, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}
	return b
}

func buildLegacyKeyFileVault(
	t *testing.T,
	vaultDir string,
	keyFilePath string,
	storeID string,
	items []legacyOfflineItemSpec,
) []byte {
	t.Helper()
	itemsDir := filepath.Join(vaultDir, "revisions", "1", "items")
	if err := os.MkdirAll(itemsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll items: %v", err)
	}
	vaultID := [16]byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	dek := make([]byte, 32)
	fileKey := make([]byte, 32)
	salt := make([]byte, 32)
	for i := range 32 {
		dek[i] = byte(0x40 + i)
		fileKey[i] = byte(0x80 + i)
		salt[i] = byte(0xc0 + i)
	}
	metaRaw := buildLegacyKeyFileMeta(t, vaultID, 1, 1, storeID, salt, dek, fileKey)
	curRaw := buildLegacyCurrent(vaultID, 1, 1, metaRaw)
	mustWriteFile(t, filepath.Join(vaultDir, "CURRENT"), curRaw, 0o600)
	mustWriteFile(t, filepath.Join(vaultDir, "revisions", "1", "vault.meta"), metaRaw, 0o600)
	mustWriteFile(t, keyFilePath, fileKey, 0o600)

	sortedItems := slices.Clone(items)
	slices.SortFunc(sortedItems, func(a, b legacyOfflineItemSpec) int {
		return cmp.Compare(a.id, b.id)
	})
	rawEntries := make([]struct {
		id  string
		raw []byte
	}, 0, len(sortedItems))
	for idx, it := range sortedItems {
		itemRaw := sealLegacyItem(t, dek, vaultID, 1, storeID, it.id, it.value, it.expiresAt, byte(idx+5))
		name, err := legacyvault.ItemFilename(it.id)
		if err != nil {
			t.Fatalf("ItemFilename(%q): %v", it.id, err)
		}
		mustWriteFile(t, filepath.Join(itemsDir, name), itemRaw, 0o600)
		rawEntries = append(rawEntries, struct {
			id  string
			raw []byte
		}{id: it.id, raw: itemRaw})
	}
	writeLegacyCommitManifest(t, filepath.Join(vaultDir, "revisions", "1", "commit"), vaultID, 1, 1, storeID, metaRaw, dek, rawEntries)
	return fileKey
}

func buildLegacyGoldenPasswordVault(t *testing.T, vaultDir string) {
	t.Helper()
	itemsDir := filepath.Join(vaultDir, "revisions", "1", "items")
	if err := os.MkdirAll(itemsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll items: %v", err)
	}
	metaPass := mustHex(t, goldenMetaPasswordHex)
	var vaultID [16]byte
	for i := range 16 {
		vaultID[i] = byte(i)
	}
	curRaw := buildLegacyCurrent(vaultID, 1, 1, metaPass)
	mustWriteFile(t, filepath.Join(vaultDir, "CURRENT"), curRaw, 0o600)
	mustWriteFile(t, filepath.Join(vaultDir, "revisions", "1", "vault.meta"), metaPass, 0o600)
	itemName, err := legacyvault.ItemFilename(goldenItemID)
	if err != nil {
		t.Fatalf("ItemFilename: %v", err)
	}
	mustWriteFile(t, filepath.Join(itemsDir, itemName), mustHex(t, goldenItemHex), 0o600)
}

func buildLegacyContainer(magic string, fields []byte, payloadLen int) []byte {
	out := make([]byte, 0, 16+len(fields))
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, uint16(16+len(fields)))
	out = binary.BigEndian.AppendUint32(out, uint32(payloadLen))
	return append(out, fields...)
}

func appendLegacyLP(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...)
}

func buildLegacyCurrent(vaultID [16]byte, rev, gen uint64, metaRaw []byte) []byte {
	sum := sha256.Sum256(metaRaw)
	fields := append([]byte(nil), vaultID[:]...)
	fields = binary.BigEndian.AppendUint64(fields, rev)
	fields = binary.BigEndian.AppendUint64(fields, gen)
	fields = append(fields, sum[:]...)
	return buildLegacyContainer("XOPSCURR", fields, 0)
}

func buildLegacyKeyFileMeta(t *testing.T, vaultID [16]byte, rev, gen uint64, storeID string, salt, dek, fileKey []byte) []byte {
	t.Helper()
	var nonce [12]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	info := appendLegacyLP(nil, "XOps/encrypted-file/v1/key-file-wrap")
	info = append(info, vaultID[:]...)
	info = appendLegacyLP(info, storeID)
	wrapKey, err := hkdf.Key(sha256.New, fileKey, salt, string(info), 32)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	fields := binary.BigEndian.AppendUint16(nil, uint16(legacyvault.WrapSuiteKeyFile))
	fields = binary.BigEndian.AppendUint16(fields, 1)
	fields = append(fields, vaultID[:]...)
	fields = binary.BigEndian.AppendUint64(fields, gen)
	fields = binary.BigEndian.AppendUint64(fields, rev)
	fields = binary.BigEndian.AppendUint32(fields, 0)
	fields = binary.BigEndian.AppendUint32(fields, 0)
	fields = append(fields, 0, byte(len(salt)))
	fields = append(fields, salt...)
	fields = append(fields, nonce[:]...)
	fields = appendLegacyLP(fields, storeID)
	header := buildLegacyContainer("XOPSMETA", fields, 48)
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return gcm.Seal(header, nonce[:], dek, header)
}

func sealLegacyItem(t *testing.T, dek []byte, vaultID [16]byte, gen uint64, storeID, itemID, value string, expiresAt *time.Time, nonceSeed byte) []byte {
	t.Helper()
	var nonce [12]byte
	for i := range nonce {
		nonce[i] = nonceSeed + byte(i)
	}
	var flag byte
	var expNano int64
	if expiresAt != nil {
		flag = 1
		expNano = expiresAt.UTC().UnixNano()
	}
	fields := binary.BigEndian.AppendUint16(nil, 1)
	fields = append(fields, vaultID[:]...)
	fields = binary.BigEndian.AppendUint64(fields, gen)
	fields = append(fields, nonce[:]...)
	fields = append(fields, flag)
	fields = binary.BigEndian.AppendUint64(fields, uint64(expNano))
	fields = appendLegacyLP(appendLegacyLP(fields, storeID), itemID)
	header := buildLegacyContainer("XOPSITEM", fields, len(value)+16)
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return gcm.Seal(header, nonce[:], []byte(value), header)
}

func writeLegacyCommitManifest(t *testing.T, commitDir string, vaultID [16]byte, rev, gen uint64, storeID string, metaRaw, dek []byte, items []struct {
	id  string
	raw []byte
}) {
	t.Helper()
	var hashes [][32]byte
	for idx, it := range items {
		block := make([]byte, 0, 128)
		block = append(block, "XOPSMANF"...)
		block = binary.BigEndian.AppendUint16(block, 1)
		block = binary.BigEndian.AppendUint32(block, uint32(idx))
		block = binary.BigEndian.AppendUint32(block, 1)
		block = appendLegacyLP(block, it.id)
		block = binary.BigEndian.AppendUint32(block, uint32(len(it.raw)))
		itemSum := sha256.Sum256(it.raw)
		block = append(block, itemSum[:]...)
		mustWriteFile(t, filepath.Join(commitDir, fmt.Sprintf("target-%08d.manifest", idx)), block, 0o600)
		hashes = append(hashes, sha256.Sum256(block))
	}
	root, err := legacyvault.ManifestRoot(hashes)
	if err != nil {
		t.Fatalf("ManifestRoot: %v", err)
	}
	metaSum := sha256.Sum256(metaRaw)
	var opID [16]byte
	opID[0] = 0xAA
	payload := append([]byte("XOPSTXNS"), 0, 1)
	payload = append(payload, opID[:]...)
	payload = append(payload, 1, 5)
	payload = append(payload, make([]byte, 16)...)
	payload = append(payload, vaultID[:]...)
	payload = appendLegacyLP(appendLegacyLP(payload, ""), storeID)
	for _, n := range []uint64{0, rev, 0, gen} {
		payload = binary.BigEndian.AppendUint64(payload, n)
	}
	payload = append(payload, make([]byte, 32)...)
	payload = append(payload, metaSum[:]...)
	payload = append(payload, make([]byte, 32)...)
	payload = append(payload, root[:]...)
	payload = binary.BigEndian.AppendUint64(payload, 0)
	payload = binary.BigEndian.AppendUint64(payload, uint64(len(items)))
	payload = binary.BigEndian.AppendUint16(payload, 0)

	info := appendLegacyLP(nil, "XOps/encrypted-file/v1/transaction-mac")
	info = appendLegacyLP(info, storeID)
	info = binary.BigEndian.AppendUint64(info, gen)
	macKey, err := hkdf.Key(sha256.New, dek, vaultID[:], string(info), 32)
	if err != nil {
		t.Fatalf("hkdf macKey: %v", err)
	}
	m := hmac.New(sha256.New, macKey)
	_, _ = m.Write(payload)
	envBytes, err := jsonv2.Marshal(struct {
		Payload   string `json:"payload"`
		SourceMAC string `json:"source_mac"`
		TargetMAC string `json:"target_mac"`
	}{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		TargetMAC: base64.StdEncoding.EncodeToString(m.Sum(nil)),
	})
	if err != nil {
		t.Fatalf("marshal commit state: %v", err)
	}
	mustWriteFile(t, filepath.Join(commitDir, "state"), envBytes, 0o600)
}
