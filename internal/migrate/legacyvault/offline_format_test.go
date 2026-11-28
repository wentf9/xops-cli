package legacyvault_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

// 以下公开测试向量逐字节摘自旧版基线 feat/openssh-compatibility:internal/credentialfile/format/testdata/vectors.json，
// 由独立 Python cryptography + libargon2 生成，用于核验与旧版冻结 v1 二进制容器 100% 字节级一致。
const (
	goldenCurrentHex      = "584f5053435552520001005000000000000102030405060708090a0b0c0d0e0f00000000000000010000000000000001146c12ab4c2c4ca120f06ffb99fa1066dd33e8f0f9e92795f10fa8a06900a59c"
	goldenMetaFileHex     = "584f50534d455441000100730000003000020001000102030405060708090a0b0c0d0e0f0000000000000001000000000000000100000000000000000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f000102030405060708090a0b00076f66666c696e6505e7d55a5ab0c00e696ab2284c4d0e2b8392c7bdd6c36a8d63ec331aa6dd5529bd3dd919dcbbf024369f2f2c44a5ccf4"
	goldenMetaPasswordHex = "584f50534d455441000100630000003000010001000102030405060708090a0b0c0d0e0f00000000000000010000000000000001000100000000000301107075626c69632d746573742d73616c74000102030405060708090a0b00076f66666c696e659af68c04d0ad7ef53b6e431b0b226d9a20e6d345e7849d1c84107a3f91cafb249ed2ae916bbe252d0f8065b377da7883"
	goldenFileKeyHex      = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	goldenPasswordStr     = "public-test-password-only"
	goldenSecretStr       = "public server password"
	goldenItemID          = "0123456789abcdef0123456789abcdef"
	goldenItemHex         = "584f50534954454d0001006a000000260001000102030405060708090a0b0c0d0e0f0000000000000001000102030405060708090a0b00000000000000000000076f66666c696e65002030313233343536373839616263646566303132333435363738396162636465663777b477ac86e268e833e1eec3c9080cf0a5f05b821f10cf091076e69f2730fbee9b7d7642fa"
	goldenItemExpiryHex   = "584f50534954454d0001006a000000260001000102030405060708090a0b0c0d0e0f0000000000000001000102030405060708090a0b0118fae2769b0fcd1500076f66666c696e65002030313233343536373839616263646566303132333435363738396162636465663777b477ac86e268e833e1eec3c9080cf0a5f05b821ff2b51e22ec1eaa2a10413886d4071d15"
	goldenManifest0Hex    = "584f50534d414e4600010000000000000001002030313233343536373839616263646566303132333435363738396162636465660000009018af32accc1cd754175f5b8281caa36c4b17f143b07f8cc49fab0eb9f1bf4a30"
	goldenManifest1Hex    = "584f50534d414e460001000000010000000100207a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a0000009000c2c4667484405f875e7995d8363c6b6f2b949e07ca55218555cd9272962bff"
	goldenManifestRootHex = "9941cdeb348bec9c562982f28fcbf67ac3c29b5713de6685a342e079343f6550"
	goldenEmptyRootHex    = "1871cac2e9f4de865dbf57dfc6b662557429d82cfd90282c39d5ff2fa3583d0e"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString 失败: %v", err)
	}
	return b
}

func TestParseGoldenCurrentAndMeta(t *testing.T) {
	curRaw := mustHex(t, goldenCurrentHex)
	metaFileRaw := mustHex(t, goldenMetaFileHex)
	metaPassRaw := mustHex(t, goldenMetaPasswordHex)

	cur, err := legacyvault.ParseCurrent(curRaw)
	if err != nil {
		t.Fatalf("ParseCurrent(golden) 失败: %v", err)
	}
	if cur.Revision != 1 || cur.Generation != 1 {
		t.Fatalf("意外 Revision/Generation: %d/%d", cur.Revision, cur.Generation)
	}

	metaFile, err := legacyvault.ParseMeta(metaFileRaw)
	if err != nil {
		t.Fatalf("ParseMeta(key-file) 失败: %v", err)
	}
	if metaFile.Suite != legacyvault.WrapSuiteKeyFile || !metaFile.Suite.IsValid() || metaFile.Suite.String() != "key-file" {
		t.Fatalf("WrapSuiteKeyFile 解析异常: %v", metaFile.Suite)
	}
	if !cur.Matches(metaFileRaw, metaFile) || metaFile.StoreID != "offline" || len(metaFile.Salt) != legacyvault.LegacyKeyFileSaltBytes {
		t.Fatalf("golden CURRENT/metaFile 校验失败: store=%q saltLen=%d", metaFile.StoreID, len(metaFile.Salt))
	}

	metaPass, err := legacyvault.ParseMeta(metaPassRaw)
	if err != nil {
		t.Fatalf("ParseMeta(password) 失败: %v", err)
	}
	if metaPass.Suite != legacyvault.WrapSuitePassword || metaPass.Suite.String() != "password" || string(metaPass.Salt) != "public-test-salt" {
		t.Fatalf("metaPass 字段异常: suite=%v salt=%q", metaPass.Suite, string(metaPass.Salt))
	}
	if legacyvault.WrapSuiteInvalid.IsValid() || legacyvault.WrapSuiteInvalid.String() != "invalid" {
		t.Fatal("WrapSuiteInvalid 必须保持零值失败关闭")
	}
}

func TestParseAndVerifyGoldenManifests(t *testing.T) {
	b0Raw := mustHex(t, goldenManifest0Hex)
	b1Raw := mustHex(t, goldenManifest1Hex)
	wantRoot := mustHex(t, goldenManifestRootHex)
	wantEmpty := mustHex(t, goldenEmptyRootHex)

	b0, err := legacyvault.ParseManifestBlock(b0Raw)
	if err != nil || b0.Index != 0 || len(b0.Entries) != 1 || b0.Entries[0].ItemID != goldenItemID {
		t.Fatalf("ParseManifestBlock(0) 异常: block=%+v err=%v", b0, err)
	}
	b1, err := legacyvault.ParseManifestBlock(b1Raw)
	if err != nil || b1.Index != 1 || len(b1.Entries) != 1 {
		t.Fatalf("ParseManifestBlock(1) 异常: block=%+v err=%v", b1, err)
	}

	emptyRoot, err := legacyvault.ManifestRoot(nil)
	if err != nil || !bytes.Equal(emptyRoot[:], wantEmpty) {
		t.Fatalf("empty ManifestRoot 失配: got=%x want=%x err=%v", emptyRoot, wantEmpty, err)
	}
	gotRoot, err := legacyvault.ManifestRoot([][32]byte{sha256.Sum256(b0Raw), sha256.Sum256(b1Raw)})
	if err != nil || !bytes.Equal(gotRoot[:], wantRoot) {
		t.Fatalf("ManifestRoot 失配: got=%x want=%x err=%v", gotRoot, wantRoot, err)
	}
	assertGoldenManifestVerifier(t, b0Raw, b1Raw, wantRoot)
}

func assertGoldenManifestVerifier(t *testing.T, b0Raw, b1Raw, wantRoot []byte) {
	t.Helper()
	var wantRootArr [32]byte
	copy(wantRootArr[:], wantRoot)
	v, err := legacyvault.NewManifestVerifier(2, 2)
	if err != nil {
		t.Fatalf("NewManifestVerifier 失败: %v", err)
	}
	if err := v.Add(b0Raw); err != nil {
		t.Fatalf("Add(b0) 失败: %v", err)
	}
	if err := v.Add(b1Raw); err != nil {
		t.Fatalf("Add(b1) 失败: %v", err)
	}
	if err := v.Finish(wantRootArr); err != nil {
		t.Fatalf("Finish 失败: %v", err)
	}
	var zeroV legacyvault.ManifestVerifier
	if err := zeroV.Add(b0Raw); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("零值 Add = %v, 期望 ErrCorruptData", err)
	}
	if err := zeroV.Finish(wantRootArr); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("零值 Finish = %v, 期望 ErrCorruptData", err)
	}
}

func TestFormatNegativeValidation(t *testing.T) {
	badVer := bytes.Clone(mustHex(t, goldenCurrentHex))
	badVer[9] = 2
	if _, err := legacyvault.ParseCurrent(badVer); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未知版本 CURRENT = %v, 期望 ErrUnsupported", err)
	}
	badMagic := bytes.Clone(mustHex(t, goldenCurrentHex))
	badMagic[0] = 'Z'
	if _, err := legacyvault.ParseCurrent(badMagic); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("非法魔数 CURRENT = %v, 期望 ErrCorruptData", err)
	}

	badMetaSuite := bytes.Clone(mustHex(t, goldenMetaFileHex))
	badMetaSuite[17] = 9
	if _, err := legacyvault.ParseMeta(badMetaSuite); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未知套件 vault.meta = %v, 期望 ErrUnsupported", err)
	}

	if _, err := legacyvault.ItemFilename("bad/id"); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("含斜杠 ItemFilename = %v, 期望 ErrCorruptData", err)
	}
	gotName, err := legacyvault.ItemFilename(goldenItemID)
	if err != nil {
		t.Fatalf("ItemFilename(golden) 失败: %v", err)
	}
	wantSum := sha256.Sum256([]byte(goldenItemID))
	if gotName != hex.EncodeToString(wantSum[:])+".enc" {
		t.Fatalf("ItemFilename = %q, 期望 %x.enc", gotName, wantSum)
	}
}

func TestStructuredErrorsMatchCanonicalEnglishRender(t *testing.T) {
	enLoc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer 失败: %v", err)
	}
	_, err1 := legacyvault.ParseCurrent([]byte("short"))
	_, err2 := legacyvault.ItemFilename("bad/id")
	_, err3 := legacyvault.ResolveLegacyPassPath("../bad", "s", "i")
	for _, e := range []error{err1, err2, err3} {
		if e == nil {
			t.Fatal("期望非 nil 错误")
		}
		if got := enLoc.RenderError(e); got != e.Error() {
			t.Fatalf("enLoc.RenderError != err.Error(): got=%q want=%q", got, e.Error())
		}
	}
}
