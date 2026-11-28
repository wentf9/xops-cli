package hostkey_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestKnownHostsDB_GlobalKnownHostsReadOnly(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, userDir := newTestDB(t, nil)

	globalBase := filepath.Join(t.TempDir(), "etc-ssh")
	if err := os.MkdirAll(globalBase, 0o755); err != nil {
		t.Fatalf("MkdirAll(globalBase): %v", err)
	}
	globalDir, err := pathalg.ParseLocalDir(globalBase)
	if err != nil {
		t.Fatalf("ParseLocalDir(globalBase): %v", err)
	}
	ep := tck.MustEndpoint(t, "global.example.test", 22)
	kGlobal := makeRealBlobKey(t, "ssh-ed25519", []byte("global-trusted-host-key-blob"), "")
	kOther := makeRealBlobKey(t, "ssh-ed25519", []byte("other-host-key-blob"), "")

	globalLine := "global.example.test ssh-ed25519 " + base64.StdEncoding.EncodeToString(kGlobal.WireBlob()) + "\n"
	writeRawKnownHosts(t, globalDir, "ssh_known_hosts", globalLine)
	globalFile := filepath.Join(globalBase, "ssh_known_hosts")
	globalList, err := option.ParseKnownHostsList([]string{globalFile})
	if err != nil {
		t.Fatalf("ParseKnownHostsList(global): %v", err)
	}
	req, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: kGlobal, Mode: option.StrictHostKeyCheckingYes, KnownHosts: option.DisabledKnownHostsList(),
	})

	verifyGlobalReadOnlyAndMissing(t, ctx, db, ep, req, globalBase, globalFile, globalList)
	verifyGlobalRevokedAndNoWrite(t, ctx, db, ep, userDir, globalDir, globalFile, globalLine, globalList, kGlobal, kOther)
	verifyGlobalSymlinkRejected(t, ctx, db, req, globalBase, globalFile)
}

func verifyGlobalReadOnlyAndMissing(
	t *testing.T,
	ctx context.Context,
	db *hostkey.KnownHostsDB,
	ep netaddr.Endpoint,
	req ports.HostTrustRequest,
	globalBase, globalFile string,
	globalList option.KnownHostsList,
) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(globalBase, 0o555); err != nil {
			t.Fatalf("Chmod(0555): %v", err)
		}
		defer func() { _ = os.Chmod(globalBase, 0o755) }()
	}
	algos, err := db.PreferredAlgorithmsWithGlobal(ctx, ep, option.DisabledKnownHostsList(), globalList)
	if err != nil || !slices.Equal(algos, []string{"ssh-ed25519"}) {
		t.Fatalf("PreferredAlgorithmsWithGlobal = (%v, %v), 期望 [ssh-ed25519]", algos, err)
	}
	chk, err := db.VerifyHostKeyWithPolicy(ctx, req, globalList, option.VerifyHostKeyDNSNo)
	if err != nil || chk.Status() != ports.HostTrustTrusted {
		t.Fatalf("只读全局 known_hosts 信任命中失败: (%v, %v)", chk.Status(), err)
	}
	if _, statErr := os.Stat(globalFile + ".lock"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("只读全局 known_hosts 严禁创建旁路锁文件，Stat=%v", statErr)
	}
	missingList, _ := option.ParseKnownHostsList([]string{filepath.Join(t.TempDir(), "nonexistent-dir", "ssh_known_hosts")})
	chkMissing, err := db.VerifyHostKeyWithPolicy(ctx, req, missingList, option.VerifyHostKeyDNSNo)
	if err != nil || chkMissing.Status() != ports.HostTrustUnknown {
		t.Fatalf("缺失全局 known_hosts 应安全忽略返回 Unknown，实际 (%v, %v)", chkMissing.Status(), err)
	}
}

func verifyGlobalRevokedAndNoWrite(
	t *testing.T,
	ctx context.Context,
	db *hostkey.KnownHostsDB,
	ep netaddr.Endpoint,
	userDir, globalDir pathalg.LocalDir,
	globalFile, globalLine string,
	globalList option.KnownHostsList,
	kGlobal, kOther ports.PublicKeyInfo,
) {
	t.Helper()
	writeRawKnownHosts(t, userDir, "known_hosts", "global.example.test ssh-ed25519 "+base64.StdEncoding.EncodeToString(kOther.WireBlob())+"\n")
	writeRawKnownHosts(t, globalDir, "ssh_known_hosts", globalLine+"@revoked global.example.test ssh-ed25519 "+base64.StdEncoding.EncodeToString(kOther.WireBlob())+"\n")
	reqRevoked, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: kOther, Mode: option.StrictHostKeyCheckingYes,
	})
	chkRev, err := db.VerifyHostKeyWithPolicy(ctx, reqRevoked, globalList, option.VerifyHostKeyDNSNo)
	if err != nil || chkRev.Status() != ports.HostTrustRevoked {
		t.Fatalf("全局 @revoked 须压倒用户信任，实际 (%v, %v)", chkRev.Status(), err)
	}
	epNew := tck.MustEndpoint(t, "user-only.example.test", 22)
	if err := db.RecordHostKeyWithHash(ctx, epNew, kGlobal, option.UnsetKnownHostsList(), false); err != nil {
		t.Fatalf("RecordHostKeyWithHash: %v", err)
	}
	rawGlobalAfter, _ := os.ReadFile(globalFile)
	if strings.Contains(string(rawGlobalAfter), "user-only.example.test") {
		t.Fatalf("RecordHostKeyWithHash 严禁写入全局 known_hosts")
	}
}

func verifyGlobalSymlinkRejected(
	t *testing.T,
	ctx context.Context,
	db *hostkey.KnownHostsDB,
	req ports.HostTrustRequest,
	globalBase, globalFile string,
) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	linkPath := filepath.Join(globalBase, "symlink_known_hosts")
	if err := os.Symlink(globalFile, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	linkList, _ := option.ParseKnownHostsList([]string{linkPath})
	if _, err := db.VerifyHostKeyWithPolicy(ctx, req, linkList, option.VerifyHostKeyDNSNo); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接全局 known_hosts 须返回 ErrSymlinkRejected，实际 %v", err)
	}
}

func TestKnownHostsDB_RecordHostKeyWithHashPerCallAndFallbackEntropy(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	// DB 级未启用 HashHostnames 且未注入 Entropy 时，单次策略传 hashHostnames=true 仍应安全写入 |1|salt|hash。
	db, dir := newTestDB(t, nil)
	ep := tck.MustEndpoint(t, "hashed-percall.example.test", 2222)
	key := makeRealBlobKey(t, "ssh-ed25519", []byte("per-call-hash-key-blob"), "ops@test")

	if err := db.RecordHostKeyWithHash(ctx, ep, key, option.UnsetKnownHostsList(), true); err != nil {
		t.Fatalf("RecordHostKeyWithHash(true): %v", err)
	}
	// 重复记录同一端点与公钥必须幂等，不追加重复行。
	if err := db.RecordHostKeyWithHash(ctx, ep, key, option.UnsetKnownHostsList(), true); err != nil {
		t.Fatalf("第二次 RecordHostKeyWithHash(true): %v", err)
	}
	dest, _ := pathalg.ParseLocalRootedDest("known_hosts")
	var raw []byte
	if err := osfs.NewScopedRootFS().WithRoot(dir, func(root ports.RootHandle) error {
		lim, _ := ports.NewReadLimits(1 << 20)
		var rErr error
		raw, rErr = root.ReadAllBounded(dest, lim)
		return rErr
	}); err != nil {
		t.Fatalf("读取 known_hosts 失败: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "hashed-percall.example.test") {
		t.Fatalf("hash_known_hosts=true 严禁泄露明文主机名: %q", text)
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "|1|") {
		t.Fatalf("应存在且仅存在 1 行 |1|salt|hash 记录，实际 %q", text)
	}
	req, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: key, Mode: option.StrictHostKeyCheckingYes,
	})
	chk, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSNo)
	if err != nil || chk.Status() != ports.HostTrustTrusted {
		t.Fatalf("哈希写入后核验必须返回 Trusted，实际 (%v, %v)", chk.Status(), err)
	}
}

func TestKnownHostsDB_VerifyHostKeyDNSPolicyModes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sshfp := sim.NewSimSSHFPLookup()
	db, _ := newTestDB(t, func(cfg *hostkey.Config) { cfg.SSHFPLookup = sshfp })
	ep := tck.MustEndpoint(t, "dns-policy.example.test", 22)
	key := makeRealBlobKey(t, "ssh-ed25519", []byte("dns-policy-ed25519-blob"), "")
	sum := sha256.Sum256(key.WireBlob())
	matchRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum[:], Authenticated: true})
	badSum := sha256.Sum256([]byte("conflicting-host-key"))
	badRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: badSum[:], Authenticated: true})
	req, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: key, Mode: option.StrictHostKeyCheckingAsk,
	})

	sshfp.SetRecords(ep.Host(), matchRec)
	// VerifyHostKeyDNS=no：绝不因 SSHFP 自动信任。
	chkNo, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSNo)
	if err != nil || chkNo.Status() != ports.HostTrustUnknown {
		t.Fatalf("VerifyHostKeyDNS=no 应维持 Unknown，实际 (%v, %v)", chkNo.Status(), err)
	}
	// VerifyHostKeyDNS=yes：DNSSEC 匹配自动信任。
	chkYes, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSYes)
	if err != nil || chkYes.Status() != ports.HostTrustTrusted {
		t.Fatalf("VerifyHostKeyDNS=yes 匹配应返回 Trusted，实际 (%v, %v)", chkYes.Status(), err)
	}
	// VerifyHostKeyDNS=ask：DNSSEC 匹配仍须人工确认（维持 Unknown 而非静默 Trusted）。
	chkAsk, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSAsk)
	if err != nil || chkAsk.Status() != ports.HostTrustUnknown {
		t.Fatalf("VerifyHostKeyDNS=ask 匹配应维持 Unknown 等待确认，实际 (%v, %v)", chkAsk.Status(), err)
	}

	// DNSSEC 冲突：yes 与 ask 均必须返回 Mismatch；no 则跳过 DNS 核验。
	sshfp.SetRecords(ep.Host(), badRec)
	chkAskBad, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSAsk)
	if err != nil || chkAskBad.Status() != ports.HostTrustMismatch {
		t.Fatalf("VerifyHostKeyDNS=ask 冲突须返回 Mismatch，实际 (%v, %v)", chkAskBad.Status(), err)
	}
	chkNoBad, err := db.VerifyHostKeyWithPolicy(ctx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSNo)
	if err != nil || chkNoBad.Status() != ports.HostTrustUnknown {
		t.Fatalf("VerifyHostKeyDNS=no 应跳过 SSHFP 返回 Unknown，实际 (%v, %v)", chkNoBad.Status(), err)
	}
}
