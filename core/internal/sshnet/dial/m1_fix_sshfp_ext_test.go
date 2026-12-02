package dial_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type countingDNSResolver struct {
	inner ports.DNSResolverPort
	calls atomic.Int32
}

func (c *countingDNSResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error) {
	return c.inner.LookupIP(ctx, host, family)
}

func (c *countingDNSResolver) LookupCNAME(ctx context.Context, host string) (ports.DNSCNAMEResult, error) {
	return c.inner.LookupCNAME(ctx, host)
}

func (c *countingDNSResolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (ports.DNSSSHFPResult, error) {
	c.calls.Add(1)
	return c.inner.LookupSSHFP(ctx, host)
}

// TestDial_SSHFPLookupSingleQueryDeduplication 验证：
// 当 HostTrust 实现 policyHostTrustVerifier（如 KnownHostsDB）且 Dialer 与 KnownHostsDB 同注入 DNSResolver 时，
// 无论 VerifyHostKeyDNS=yes、ask 还是 DNS 未命中，SSHFP 查询精确仅调用 1 次（彻底消除重复查询）。
func TestDial_SSHFPLookupSingleQueryDeduplication(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}

	simSSHFP := sim.NewSimDNSResolver(nil)
	counter := &countingDNSResolver{inner: simSSHFP}

	base, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	sshDir, err := base.JoinComponent("ssh")
	if err != nil {
		t.Fatalf("JoinComponent: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(sshDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS:      rootFS,
		DefaultDir:  sshDir,
		DNSResolver: counter,
	})
	if err != nil {
		t.Fatalf("NewKnownHostsDB: %v", err)
	}

	inter := &countingInteraction{canInteract: true, confirmOK: true}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   db,
		DNSResolver: counter,
		Agent:       &testSignerPort{signer: key, pub: pub},
		Interaction: inter,
		DialContext: srv.dialFunc(),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	sum256 := sha256.Sum256(srvPub.WireBlob())
	goodRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})

	// 1. VerifyHostKeyDNS=yes：自动信任且精确查询 1 次。
	epYes := tck.MustEndpoint(t, "dedup-yes.example.test", 22)
	simSSHFP.SetRecords(epYes.Host(), goodRec)
	counter.calls.Store(0)
	assertDialSucceeds(t, ctx, d, epYes, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true))
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("VerifyHostKeyDNS=yes 期望 LookupSSHFP 调用 1 次，实际 %d 次", got)
	}

	// 2. VerifyHostKeyDNS=ask：KnownHostsDB 返回 Unknown 后 Dialer 严禁二次查询，精确查询 1 次并弹 1 次确认。
	epAsk := tck.MustEndpoint(t, "dedup-ask.example.test", 22)
	simSSHFP.SetRecords(epAsk.Host(), goodRec)
	counter.calls.Store(0)
	inter.confirmCnt.Store(0)
	assertDialSucceeds(t, ctx, d, epAsk, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAsk).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSAsk))
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("VerifyHostKeyDNS=ask 期望 LookupSSHFP 调用 1 次，实际 %d 次", got)
	}
	if got := inter.confirmCnt.Load(); got != 1 {
		t.Fatalf("VerifyHostKeyDNS=ask 期望触发 1 次 Confirm，实际 %d 次", got)
	}

	// 3. DNS 无 SSHFP 记录（ErrNotFound）：仅查询 1 次并返回 ErrHostKeyUnknown。
	epMiss := tck.MustEndpoint(t, "dedup-miss.example.test", 22)
	counter.calls.Store(0)
	hopMiss, digMiss := mustSingleHopPlan(t, epMiss, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes))
	if _, err := d.DialHop(ctx, hopMiss, digMiss, nil); !errors.Is(err, ports.ErrHostKeyUnknown) {
		t.Fatalf("无 SSHFP 记录时须返回 ErrHostKeyUnknown，实际 %v", err)
	}
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("SSHFP 未命中时期望 LookupSSHFP 调用 1 次，实际 %d 次", got)
	}
}

// TestDial_FallbackSSHFPAlgorithmGranularity 验证 Dialer 兜底路径复用 hostkey.EvaluateSSHFPRecords：
// 跨算法（Ed25519 SHA-256 + RSA SHA-1）放行 RSA 主机密钥，同算法（RSA 冲突 SHA-256 + RSA 匹配 SHA-1）阻断降级。
func TestDial_FallbackSSHFPAlgorithmGranularity(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cliKey, _, _, cliPub := generateTestEd25519Key(t, "")

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaHostSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(rsa): %v", err)
	}
	srv, _ := newLoopbackSSHSpec(t)
	srv.hostSigner = rsaHostSigner
	srv.authorizedPubs = []ssh.PublicKey{cliKey.PublicKey()}

	rsaBlob := rsaHostSigner.PublicKey().Marshal()
	rsaSum1 := sha1.Sum(rsaBlob)
	edOtherSum256 := sha256.Sum256([]byte("other-ed25519-host-key"))
	rsaBadSum256 := sha256.Sum256([]byte("other-rsa-host-key"))

	edAuth256, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: edOtherSum256[:], Authenticated: true})
	rsaAuth1, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 1, FingerprintType: 1, Digest: rsaSum1[:], Authenticated: true})
	rsaBadAuth256, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 1, FingerprintType: 2, Digest: rsaBadSum256[:], Authenticated: true})

	simSSHFP := sim.NewSimDNSResolver(nil)
	ep := tck.MustEndpoint(t, "fallback-algo.example.test", 22)
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   sim.NewSimHostTrust(),
		DNSResolver: simSSHFP,
		Agent:       &testSignerPort{signer: cliKey, pub: cliPub},
		DialContext: srv.dialFunc(),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	_ = inventory.KeyFingerprintFromSHA256(sha256.Sum256(rsaBlob))
	layer := option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true)

	// 1. 跨算法（Ed25519 SHA-256 + RSA SHA-1）：RSA 主机密钥成功通过 SSHFP 校验。
	simSSHFP.SetRecords(ep.Host(), edAuth256, rsaAuth1)
	assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), layer)

	// 2. 同算法降级拦截（RSA 冲突 SHA-256 + RSA 匹配 SHA-1）：必须拒绝并返回 ErrHostKeyMismatch。
	simSSHFP.SetRecords(ep.Host(), rsaBadAuth256, rsaAuth1)
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), layer)
	if _, err := d.DialHop(ctx, hop, dig, nil); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("同算法 RSA SHA-256 冲突与 RSA SHA-1 并存须返回 ErrHostKeyMismatch，实际 %v", err)
	}
}

// TestDial_FallbackSSHFPWhenKnownHostsDBWithoutDNSResolver 验证：
// 当 KnownHostsDB 未注入 DNSResolver 而 Dialer 注入了 DNSResolver 时：
//  1. 未知主机密钥在 VerifyHostKeyDNS=yes 下仍触发 Dialer.applyFallbackSSHFP 放行（精确查询 1 次）与冲突拦截；
//  2. 全局只读 known_hosts 仍被 VerifyHostKeyWithPolicy 完整保留，命中全局可信密钥时零 SSHFP DNS 查询。
func TestDial_FallbackSSHFPWhenKnownHostsDBWithoutDNSResolver(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}

	simSSHFP := sim.NewSimDNSResolver(nil)
	counter := &countingDNSResolver{inner: simSSHFP}

	tmpDir := t.TempDir()
	base, err := pathalg.ParseLocalDir(tmpDir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	sshDir, err := base.JoinComponent("ssh")
	if err != nil {
		t.Fatalf("JoinComponent: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(sshDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	// 刻意不给 KnownHostsDB 注入 DNSResolver，仅注入到 Dialer。
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{RootFS: rootFS, DefaultDir: sshDir})
	if err != nil {
		t.Fatalf("NewKnownHostsDB: %v", err)
	}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   db,
		DNSResolver: counter,
		Agent:       &testSignerPort{signer: key, pub: pub},
		DialContext: srv.dialFunc(),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	sum256 := sha256.Sum256(srvPub.WireBlob())
	goodRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})
	badSum := sha256.Sum256([]byte("conflict-sshfp-key"))
	badRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: badSum[:], Authenticated: true})

	// 1. 未知主机通过 Dialer.applyFallbackSSHFP 匹配并精确查询 1 次。
	epFallback := tck.MustEndpoint(t, "kh-nodns-ok.example.test", 22)
	simSSHFP.SetRecords(epFallback.Host(), goodRec)
	counter.calls.Store(0)
	layer := option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true)
	assertDialSucceeds(t, ctx, d, epFallback, mustAgentAuth(t), layer)
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("KnownHostsDB 无 DNSResolver 时兜底 SSHFP 期望查询 1 次，实际 %d 次", got)
	}

	// 2. 冲突 SSHFP 在兜底路径返回 ErrHostKeyMismatch（查询 1 次）。
	simSSHFP.SetRecords(epFallback.Host(), badRec)
	counter.calls.Store(0)
	hopBad, digBad := mustSingleHopPlan(t, epFallback, mustAgentAuth(t), layer)
	if _, err := d.DialHop(ctx, hopBad, digBad, nil); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("冲突 SSHFP 期望返回 ErrHostKeyMismatch，实际 %v", err)
	}
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("冲突 SSHFP 兜底查询期望 1 次，实际 %d 次", got)
	}

	// 3. 全局 known_hosts 命中可信密钥时直接放行，0 次 SSHFP 查询。
	epGlobal := tck.MustEndpoint(t, "kh-global-hit.example.test", 22)
	globalPath := filepath.Join(tmpDir, "ssh_known_hosts")
	line := "kh-global-hit.example.test ssh-ed25519 " + base64.StdEncoding.EncodeToString(srvPub.WireBlob()) + "\n"
	if err := os.WriteFile(globalPath, []byte(line), 0o600); err != nil {
		t.Fatalf("WriteFile(global known_hosts): %v", err)
	}
	globalList, err := option.ParseKnownHostsList([]string{globalPath})
	if err != nil {
		t.Fatalf("ParseKnownHostsList: %v", err)
	}
	counter.calls.Store(0)
	assertDialSucceeds(t, ctx, d, epGlobal, mustAgentAuth(t), layer.WithGlobalKnownHostsFiles(globalList))
	if got := counter.calls.Load(); got != 0 {
		t.Fatalf("全局 known_hosts 命中时不应触发 SSHFP 查询，实际 %d 次", got)
	}
}
