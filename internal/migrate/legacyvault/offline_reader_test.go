package legacyvault_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"golang.org/x/crypto/argon2"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time                  { return c.now }
func (c fixedClock) Since(t time.Time) time.Duration { return c.now.Sub(t) }
func (c fixedClock) NewTimer(time.Duration) ports.Timer {
	return nil
}
func (c fixedClock) Sleep(context.Context, time.Duration) error { return nil }

type dirEntrySnap struct {
	rel     string
	mode    fs.FileMode
	size    int64
	modTime int64
}

func snapshotTree(t *testing.T, root string) []dirEntrySnap {
	t.Helper()
	var out []dirEntrySnap
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		out = append(out, dirEntrySnap{
			rel:     rel,
			mode:    info.Mode(),
			size:    info.Size(),
			modTime: info.ModTime().UnixNano(),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree 失败: %v", err)
	}
	return out
}

func assertTreeUnchanged(t *testing.T, before, after []dirEntrySnap) {
	t.Helper()
	if !slices.Equal(before, after) {
		t.Fatalf("只读快照产生磁盘副作用:\nbefore=%+v\nafter=%+v", before, after)
	}
}

func mustLocalDir(t *testing.T, p string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(p)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q) 失败: %v", p, err)
	}
	return d
}

func mustLocalDest(t *testing.T, p string) pathalg.LocalRootedDest {
	t.Helper()
	d, err := pathalg.ParseLocalRootedDest(p)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q) 失败: %v", p, err)
	}
	return d
}

func buildTestContainer(magic string, fields []byte, payloadLen int) []byte {
	out := make([]byte, 0, 16+len(fields))
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, uint16(16+len(fields)))
	out = binary.BigEndian.AppendUint32(out, uint32(payloadLen))
	return append(out, fields...)
}

func appendTestLP(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...)
}

func sealTestItem(t *testing.T, dek []byte, vaultID [16]byte, gen uint64, storeID, itemID, value string, expiresAt *time.Time, nonceSeed byte) []byte {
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
	fields = appendTestLP(appendTestLP(fields, storeID), itemID)
	header := buildTestContainer("XOPSITEM", fields, len(value)+16)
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

func buildTestCurrent(vaultID [16]byte, rev, gen uint64, metaRaw []byte) []byte {
	sum := sha256.Sum256(metaRaw)
	fields := append([]byte(nil), vaultID[:]...)
	fields = binary.BigEndian.AppendUint64(fields, rev)
	fields = binary.BigEndian.AppendUint64(fields, gen)
	fields = append(fields, sum[:]...)
	return buildTestContainer("XOPSCURR", fields, 0)
}

func buildTestMeta(t *testing.T, suite legacyvault.WrapSuite, vaultID [16]byte, rev, gen uint64, storeID string, salt, dek, rawKeyOrPass []byte) []byte {
	t.Helper()
	var nonce [12]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	var mem, iter uint32
	var parallel uint8
	var wrapKey []byte
	if suite == legacyvault.WrapSuitePassword {
		mem, iter, parallel = 65536, 3, 1
		wrapKey = argon2.IDKey(rawKeyOrPass, salt, iter, mem, parallel, 32)
	} else {
		info := appendTestLP(nil, "XOps/encrypted-file/v1/key-file-wrap")
		info = append(info, vaultID[:]...)
		info = appendTestLP(info, storeID)
		var err error
		wrapKey, err = hkdf.Key(sha256.New, rawKeyOrPass, salt, string(info), 32)
		if err != nil {
			t.Fatalf("hkdf.Key: %v", err)
		}
	}
	fields := binary.BigEndian.AppendUint16(nil, uint16(suite))
	fields = binary.BigEndian.AppendUint16(fields, 1)
	fields = append(fields, vaultID[:]...)
	fields = binary.BigEndian.AppendUint64(fields, gen)
	fields = binary.BigEndian.AppendUint64(fields, rev)
	fields = binary.BigEndian.AppendUint32(fields, mem)
	fields = binary.BigEndian.AppendUint32(fields, iter)
	fields = append(fields, parallel, byte(len(salt)))
	fields = append(fields, salt...)
	fields = append(fields, nonce[:]...)
	fields = appendTestLP(fields, storeID)
	header := buildTestContainer("XOPSMETA", fields, 48)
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

func writeTestCommitManifest(t *testing.T, commitDir string, vaultID [16]byte, rev, gen uint64, storeID string, metaRaw, dek []byte, items []struct {
	id  string
	raw []byte
}) {
	t.Helper()
	if err := os.MkdirAll(commitDir, 0o700); err != nil {
		t.Fatalf("MkdirAll commit: %v", err)
	}
	var hashes [][32]byte
	for idx, it := range items {
		block := make([]byte, 0, 128)
		block = append(block, "XOPSMANF"...)
		block = binary.BigEndian.AppendUint16(block, 1)
		block = binary.BigEndian.AppendUint32(block, uint32(idx))
		block = binary.BigEndian.AppendUint32(block, 1)
		block = appendTestLP(block, it.id)
		block = binary.BigEndian.AppendUint32(block, uint32(len(it.raw)))
		itemSum := sha256.Sum256(it.raw)
		block = append(block, itemSum[:]...)
		name := fmt.Sprintf("target-%08d.manifest", idx)
		if err := os.WriteFile(filepath.Join(commitDir, name), block, 0o600); err != nil {
			t.Fatalf("写 manifest 块失败: %v", err)
		}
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
	payload = append(payload, 1, 5) // OpInit, Committed
	payload = append(payload, make([]byte, 16)...)
	payload = append(payload, vaultID[:]...)
	payload = appendTestLP(appendTestLP(payload, ""), storeID)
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

	info := appendTestLP(nil, "XOps/encrypted-file/v1/transaction-mac")
	info = appendTestLP(info, storeID)
	info = binary.BigEndian.AppendUint64(info, gen)
	macKey, err := hkdf.Key(sha256.New, dek, vaultID[:], string(info), 32)
	if err != nil {
		t.Fatalf("hkdf tx mac: %v", err)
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
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(commitDir, "state"), envBytes, 0o600); err != nil {
		t.Fatalf("写 commit/state 失败: %v", err)
	}
}

func TestReadOfflineSnapshot_GoldenKeyFileAndZeroSideEffects(t *testing.T) {
	base := t.TempDir()
	vaultDir := filepath.Join(base, "credentials")
	itemsDir := filepath.Join(vaultDir, "revisions", "1", "items")
	if err := os.MkdirAll(itemsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "CURRENT"), mustHex(t, goldenCurrentHex), 0o600); err != nil {
		t.Fatalf("写 CURRENT: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "revisions", "1", "vault.meta"), mustHex(t, goldenMetaFileHex), 0o600); err != nil {
		t.Fatalf("写 vault.meta: %v", err)
	}
	itemName, err := legacyvault.ItemFilename(goldenItemID)
	if err != nil {
		t.Fatalf("ItemFilename: %v", err)
	}
	if err := os.WriteFile(filepath.Join(itemsDir, itemName), mustHex(t, goldenItemHex), 0o600); err != nil {
		t.Fatalf("写 golden item: %v", err)
	}
	keyPath := filepath.Join(base, "credentials.key")
	if err := os.WriteFile(keyPath, mustHex(t, goldenFileKeyHex), 0o600); err != nil {
		t.Fatalf("写 key file: %v", err)
	}

	before := snapshotTree(t, vaultDir)
	scopedFS := osfs.NewScopedRootFS()
	info, err := legacyvault.InspectOfflineVault(context.Background(), scopedFS, mustLocalDir(t, vaultDir))
	if err != nil {
		t.Fatalf("InspectOfflineVault 失败: %v", err)
	}
	if info.StoreID != "offline" || info.Suite != legacyvault.WrapSuiteKeyFile || info.Revision != 1 {
		t.Fatalf("InspectOfflineVault 结果异常: %+v", info)
	}

	var gotIDs []string
	summary, err := legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS:        scopedFS,
		VaultDir:        mustLocalDir(t, vaultDir),
		Clock:           fixedClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		ExpectedStoreID: "offline",
		KeyFile: legacyvault.KeyFileSpec{
			RootDir:  mustLocalDir(t, base),
			FileName: mustLocalDest(t, "credentials.key"),
		},
	}, nil, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
		gotIDs = append(gotIDs, meta.ItemID)
		return secret.WithBytes([]byte(goldenSecretStr), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatal("解密黄金向量明文不匹配")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReadOfflineSnapshot(golden key-file) 失败: %v", err)
	}
	if summary.TotalItems != 1 || summary.DeliveredItems != 1 || len(summary.SkippedExpired) != 0 || !slices.Equal(gotIDs, []string{goldenItemID}) {
		t.Fatalf("快照摘要异常: %+v gotIDs=%v", summary, gotIDs)
	}
	// 硬核验：旧离线库目录列表、大小、权限与 mtime 100% 零变化（绝无 .lock 文件产生）。
	assertTreeUnchanged(t, before, snapshotTree(t, vaultDir))
}

func setupPasswordTestVault(t *testing.T, now time.Time) (string, legacyvault.OfflineReadRequest) {
	t.Helper()
	base := t.TempDir()
	vaultDir := filepath.Join(base, "credentials")
	itemsDir := filepath.Join(vaultDir, "revisions", "2", "items")
	if err := os.MkdirAll(itemsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	var vaultID [16]byte
	for i := range vaultID {
		vaultID[i] = byte(0x10 + i)
	}
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(0x30 + i)
	}
	metaRaw := buildTestMeta(t, legacyvault.WrapSuitePassword, vaultID, 2, 1, "prod-offline", []byte("0123456789abcdef"), dek, []byte(goldenPasswordStr))
	mustWriteFile(t, filepath.Join(vaultDir, "CURRENT"), buildTestCurrent(vaultID, 2, 1, metaRaw), 0o600)
	mustWriteFile(t, filepath.Join(vaultDir, "revisions", "2", "vault.meta"), metaRaw, 0o600)

	expPast, expExact, expFuture := now.Add(-time.Hour), now, now.Add(time.Hour)
	itemDefs := []struct {
		id  string
		raw []byte
	}{
		{id: "a-active", raw: sealTestItem(t, dek, vaultID, 1, "prod-offline", "a-active", "secret-active", &expFuture, 1)},
		{id: "b-expired", raw: sealTestItem(t, dek, vaultID, 1, "prod-offline", "b-expired", "secret-expired", &expPast, 2)},
		{id: "c-boundary", raw: sealTestItem(t, dek, vaultID, 1, "prod-offline", "c-boundary", "secret-boundary", &expExact, 3)},
		{id: "d-forever", raw: sealTestItem(t, dek, vaultID, 1, "prod-offline", "d-forever", "secret-forever", nil, 4)},
	}
	for _, it := range itemDefs {
		name, err := legacyvault.ItemFilename(it.id)
		if err != nil {
			t.Fatalf("ItemFilename: %v", err)
		}
		mustWriteFile(t, filepath.Join(itemsDir, name), it.raw, 0o600)
	}
	writeTestCommitManifest(t, filepath.Join(vaultDir, "revisions", "2", "commit"), vaultID, 2, 1, "prod-offline", metaRaw, dek, itemDefs)
	return vaultDir, legacyvault.OfflineReadRequest{
		ScopedFS:        osfs.NewScopedRootFS(),
		VaultDir:        mustLocalDir(t, vaultDir),
		Clock:           fixedClock{now: now},
		ExpectedStoreID: "prod-offline",
	}
}

func mustWriteFile(t *testing.T, p string, data []byte, perm fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatalf("写文件 %s 失败: %v", p, err)
	}
}

func assertBoxMatchesString(t *testing.T, label string, box *secret.SecretBox, wantStr string) error {
	t.Helper()
	return secret.WithBytes([]byte(wantStr), func(want *secret.SecretBox) error {
		if !box.Equal(want) {
			t.Fatalf("条目 %s 明文不匹配", label)
		}
		return nil
	})
}

func assertPasswordSnapshotDefault(t *testing.T, req legacyvault.OfflineReadRequest) {
	t.Helper()
	wantSecrets := map[string]string{
		"a-active":  "secret-active",
		"d-forever": "secret-forever",
	}
	var delivered []string
	var summary legacyvault.OfflineReadSummary
	err := secret.WithBytes([]byte(goldenPasswordStr), func(pass *secret.SecretBox) error {
		var rErr error
		summary, rErr = legacyvault.ReadOfflineSnapshot(context.Background(), req, pass, func(meta legacyvault.LegacySecretMeta, box *secret.SecretBox) error {
			delivered = append(delivered, meta.ItemID)
			if meta.Expired {
				t.Fatalf("默认模式不应回调已过期条目: %s", meta.ItemID)
			}
			return assertBoxMatchesString(t, meta.ItemID, box, wantSecrets[meta.ItemID])
		})
		return rErr
	})
	if err != nil {
		t.Fatalf("ReadOfflineSnapshot(password) 失败: %v", err)
	}
	if !summary.CommitManifestVerified || summary.CommitManifestItems != 4 || summary.TotalItems != 4 || summary.DeliveredItems != 2 || len(summary.SkippedExpired) != 2 {
		t.Fatalf("默认模式摘要异常: %+v", summary)
	}
	if summary.SkippedExpired[0].ItemID != "b-expired" || summary.SkippedExpired[1].ItemID != "c-boundary" || !slices.Equal(delivered, []string{"a-active", "d-forever"}) {
		t.Fatalf("默认回调或跳过列表异常: delivered=%v skipped=%+v", delivered, summary.SkippedExpired)
	}
}

func assertPasswordSnapshotIncludeExpired(t *testing.T, req legacyvault.OfflineReadRequest) {
	t.Helper()
	req.IncludeExpired = true
	var allIDs []string
	var expiredFlags []bool
	err := secret.WithBytes([]byte(goldenPasswordStr), func(pass *secret.SecretBox) error {
		summary, rErr := legacyvault.ReadOfflineSnapshot(context.Background(), req, pass, func(meta legacyvault.LegacySecretMeta, _ *secret.SecretBox) error {
			allIDs = append(allIDs, meta.ItemID)
			expiredFlags = append(expiredFlags, meta.Expired)
			return nil
		})
		if rErr != nil || summary.DeliveredItems != 4 || len(summary.SkippedExpired) != 0 {
			t.Fatalf("IncludeExpired=true 异常: summary=%+v err=%v", summary, rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithBytes(IncludeExpired) 失败: %v", err)
	}
	if !slices.Equal(allIDs, []string{"a-active", "b-expired", "c-boundary", "d-forever"}) ||
		!slices.Equal(expiredFlags, []bool{false, true, true, false}) {
		t.Fatalf("IncludeExpired=true 回调异常: ids=%v expired=%v", allIDs, expiredFlags)
	}
}

func TestReadOfflineSnapshot_PasswordModeExpiryAndCommitManifest(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	vaultDir, req := setupPasswordTestVault(t, now)
	before := snapshotTree(t, vaultDir)

	assertPasswordSnapshotDefault(t, req)
	assertPasswordSnapshotIncludeExpired(t, req)
	assertPasswordSnapshotRejectsWrongPassAndMix(t, req)

	assertTreeUnchanged(t, before, snapshotTree(t, vaultDir))
}

func assertPasswordSnapshotRejectsWrongPassAndMix(t *testing.T, req legacyvault.OfflineReadRequest) {
	t.Helper()
	if err := secret.WithBytes([]byte("wrong-password-123"), func(wrongPass *secret.SecretBox) error {
		_, rErr := legacyvault.ReadOfflineSnapshot(context.Background(), req, wrongPass, func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil })
		if !errors.Is(rErr, ports.ErrAuthFailed) {
			t.Fatalf("错误口令返回 %v, 期望 ErrAuthFailed", rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes(wrongPass) 失败: %v", err)
	}
	mixReq := req
	mixReq.KeyFile = legacyvault.KeyFileSpec{RootDir: req.VaultDir, FileName: mustLocalDest(t, "CURRENT")}
	if err := secret.WithBytes([]byte(goldenPasswordStr), func(pass *secret.SecretBox) error {
		_, rErr := legacyvault.ReadOfflineSnapshot(context.Background(), mixReq, pass, func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil })
		if !errors.Is(rErr, ports.ErrInvalidArgument) {
			t.Fatalf("口令与 key-file 混配返回 %v, 期望 ErrInvalidArgument", rErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes(mix) 失败: %v", err)
	}
}

func TestReadOfflineSnapshot_TamperAndSecurityRejections(t *testing.T) {
	base := t.TempDir()
	vaultDir := filepath.Join(base, "credentials")
	if err := os.MkdirAll(filepath.Join(vaultDir, "revisions", "1", "items"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	metaRaw := mustHex(t, goldenMetaFileHex)
	mustWriteFile(t, filepath.Join(vaultDir, "CURRENT"), mustHex(t, goldenCurrentHex), 0o600)
	mustWriteFile(t, filepath.Join(vaultDir, "revisions", "1", "vault.meta"), metaRaw, 0o600)
	mustWriteFile(t, filepath.Join(base, "good.key"), mustHex(t, goldenFileKeyHex), 0o600)
	mustWriteFile(t, filepath.Join(base, "wrong.key"), make([]byte, 32), 0o600)

	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	noop := func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil }

	_, err := legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: scopedFS, VaultDir: mustLocalDir(t, vaultDir), Clock: clk,
		KeyFile: legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "wrong.key")},
	}, nil, noop)
	if !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错误 key-file = %v, 期望 ErrAuthFailed", err)
	}

	assertWideKeyFileRejectedOnUnix(t, base, vaultDir, scopedFS, clk)
	assertStrayAndExpectedStoreIDRejected(t, base, vaultDir, scopedFS, clk)
	assertTamperedMetaHashRejected(t, base, vaultDir, metaRaw, scopedFS, clk)
}

func assertStrayAndExpectedStoreIDRejected(t *testing.T, base, vaultDir string, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	t.Helper()
	noop := func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil }
	// ExpectedStoreID 不匹配 -> ErrCorruptData。
	_, err := legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: scopedFS, VaultDir: mustLocalDir(t, vaultDir), Clock: clk, ExpectedStoreID: "other-store",
		KeyFile: legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "good.key")},
	}, nil, noop)
	if !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("ExpectedStoreID 失配 = %v, 期望 ErrCorruptData", err)
	}
	// items/ 下残留 .tmp-* 文件 -> ErrCorruptData。
	tmpPath := filepath.Join(vaultDir, "revisions", "1", "items", ".tmp-leftover")
	mustWriteFile(t, tmpPath, []byte("junk"), 0o600)
	defer func() { _ = os.Remove(tmpPath) }()
	_, err = legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: scopedFS, VaultDir: mustLocalDir(t, vaultDir), Clock: clk,
		KeyFile: legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "good.key")},
	}, nil, noop)
	if !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("items/.tmp-* 文件 = %v, 期望 ErrCorruptData", err)
	}
}

func assertWideKeyFileRejectedOnUnix(t *testing.T, base, vaultDir string, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	wideKeyPath := filepath.Join(base, "wide.key")
	mustWriteFile(t, wideKeyPath, mustHex(t, goldenFileKeyHex), 0o644)
	if err := os.Chmod(wideKeyPath, 0o644); err != nil {
		t.Fatalf("chmod wide.key: %v", err)
	}
	_, err := legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: scopedFS, VaultDir: mustLocalDir(t, vaultDir), Clock: clk,
		KeyFile: legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "wide.key")},
	}, nil, func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil })
	if !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("0644 key-file = %v, 期望 ErrPermissionDenied", err)
	}
}

func assertTamperedMetaHashRejected(t *testing.T, base, vaultDir string, metaRaw []byte, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	t.Helper()
	tamperedMeta := slices.Clone(metaRaw)
	tamperedMeta[len(tamperedMeta)-1] ^= 0xff
	mustWriteFile(t, filepath.Join(vaultDir, "revisions", "1", "vault.meta"), tamperedMeta, 0o600)
	if _, err := legacyvault.InspectOfflineVault(context.Background(), scopedFS, mustLocalDir(t, vaultDir)); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("篡改 MetaHash Inspect = %v, 期望 ErrCorruptData", err)
	}
	_, err := legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: scopedFS, VaultDir: mustLocalDir(t, vaultDir), Clock: clk,
		KeyFile: legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "good.key")},
	}, nil, func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil })
	if !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("篡改 MetaHash Read = %v, 期望 ErrCorruptData", err)
	}
}

func TestReadOfflineSnapshot_TamperedCommitManifestRejected(t *testing.T) {
	base := t.TempDir()
	vaultDir := filepath.Join(base, "credentials")
	itemsDir := filepath.Join(vaultDir, "revisions", "1", "items")
	if err := os.MkdirAll(itemsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	var vaultID [16]byte
	vaultID[0] = 0x55
	dek := make([]byte, 32)
	dek[0] = 0x77
	fileKey := make([]byte, 32)
	fileKey[0] = 0x88
	salt := make([]byte, 32)
	salt[0] = 0x99
	metaRaw := buildTestMeta(t, legacyvault.WrapSuiteKeyFile, vaultID, 1, 1, "offline", salt, dek, fileKey)
	curRaw := buildTestCurrent(vaultID, 1, 1, metaRaw)
	if err := os.WriteFile(filepath.Join(vaultDir, "CURRENT"), curRaw, 0o600); err != nil {
		t.Fatalf("写 CURRENT: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "revisions", "1", "vault.meta"), metaRaw, 0o600); err != nil {
		t.Fatalf("写 vault.meta: %v", err)
	}
	if err := os.WriteFile(filepath.Join(base, "vault.key"), fileKey, 0o600); err != nil {
		t.Fatalf("写 vault.key: %v", err)
	}
	itemRaw := sealTestItem(t, dek, vaultID, 1, "offline", "item-1", "val-1", nil, 7)
	itemName, err := legacyvault.ItemFilename("item-1")
	if err != nil {
		t.Fatalf("ItemFilename: %v", err)
	}
	if err := os.WriteFile(filepath.Join(itemsDir, itemName), itemRaw, 0o600); err != nil {
		t.Fatalf("写 item: %v", err)
	}
	commitDir := filepath.Join(vaultDir, "revisions", "1", "commit")
	writeTestCommitManifest(t, commitDir, vaultID, 1, 1, "offline", metaRaw, dek, []struct {
		id  string
		raw []byte
	}{{id: "item-1", raw: itemRaw}})

	// 篡改 XOPSMANF 清单块末尾字节 -> ManifestRoot 校验必失败关闭。
	manfPath := filepath.Join(commitDir, "target-00000000.manifest")
	manfBytes, err := os.ReadFile(manfPath)
	if err != nil {
		t.Fatalf("读 manifest: %v", err)
	}
	manfBytes[len(manfBytes)-1] ^= 0x01
	if err := os.WriteFile(manfPath, manfBytes, 0o600); err != nil {
		t.Fatalf("写篡改 manifest: %v", err)
	}

	_, err = legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
		ScopedFS: osfs.NewScopedRootFS(),
		VaultDir: mustLocalDir(t, vaultDir),
		Clock:    fixedClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		KeyFile:  legacyvault.KeyFileSpec{RootDir: mustLocalDir(t, base), FileName: mustLocalDest(t, "vault.key")},
	}, nil, func(legacyvault.LegacySecretMeta, *secret.SecretBox) error { return nil })
	if !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("篡改 XOPSMANF 清单 = %v, 期望 ErrCorruptData", err)
	}
}
