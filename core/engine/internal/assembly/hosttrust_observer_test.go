package assembly_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type countingSSHFPResolver struct {
	inner ports.DNSResolverPort
	calls atomic.Int32
}

func (c *countingSSHFPResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error) {
	return c.inner.LookupIP(ctx, host, family)
}

func (c *countingSSHFPResolver) LookupCNAME(ctx context.Context, host string) (ports.DNSCNAMEResult, error) {
	return c.inner.LookupCNAME(ctx, host)
}

func (c *countingSSHFPResolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (ports.DNSSSHFPResult, error) {
	c.calls.Add(1)
	return c.inner.LookupSSHFP(ctx, host)
}

type stubAgentPort struct {
	signer ssh.Signer
	pub    ports.PublicKeyInfo
}

func (a *stubAgentPort) DialAgent(context.Context, algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (a *stubAgentPort) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	return []ports.PublicKeyInfo{a.pub}, nil
}

func (a *stubAgentPort) SignWithAgent(_ context.Context, _ algebraic.Option[inventory.AgentSpec], fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
	if !fp.Equal(a.pub.Fingerprint()) {
		var zero ports.Signature
		return zero, ports.ErrNotFound
	}
	var (
		sig *ssh.Signature
		err error
	)
	if as, ok := a.signer.(ssh.AlgorithmSigner); ok && algo != "" {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = a.signer.Sign(rand.Reader, data)
	}
	if err != nil {
		var zero ports.Signature
		return zero, err
	}
	return ports.NewSignature(sig.Format, sig.Blob)
}

func newTestEd25519Signer(t *testing.T) (ssh.Signer, ports.PublicKeyInfo) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	blob := signer.PublicKey().Marshal()
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob))
	pub, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   signer.PublicKey().Type(),
		Fingerprint: fp,
		WireBlob:    blob,
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo: %v", err)
	}
	return signer, pub
}

type pipeSSHServer struct {
	hostSigner ssh.Signer
	authPub    ssh.PublicKey
	mu         sync.Mutex
	nurseries  []*conc.Nursery
}

func (s *pipeSSHServer) serverConfig() *ssh.ServerConfig {
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(s.authPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	srvCfg.AddHostKey(s.hostSigner)
	return srvCfg
}

func (s *pipeSSHServer) serveOneConn(ln net.Listener, n *conc.Nursery, srvCfg *ssh.ServerConfig) error {
	defer func() { _ = ln.Close() }()
	srv, aErr := ln.Accept()
	if aErr != nil {
		return nil
	}
	_ = ln.Close()
	defer func() { _ = srv.Close() }()
	sc, chans, reqs, hErr := ssh.NewServerConn(srv, srvCfg)
	if hErr != nil {
		return nil
	}
	defer func() { _ = sc.Close() }()
	_ = n.Go(func(context.Context) error {
		ssh.DiscardRequests(reqs)
		return nil
	})
	for nc := range chans {
		_ = nc.Reject(ssh.Prohibited, "no channels")
	}
	return nil
}

func (s *pipeSSHServer) dialFunc(t *testing.T) dial.DialContextFunc {
	t.Helper()
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		n, err := conc.NewNursery(context.Background())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		s.mu.Lock()
		s.nurseries = append(s.nurseries, n)
		s.mu.Unlock()
		srvCfg := s.serverConfig()
		if err := n.Go(func(context.Context) error {
			return s.serveOneConn(ln, n, srvCfg)
		}); err != nil {
			_ = ln.Close()
			_ = n.Close()
			return nil, err
		}
		var nd net.Dialer
		cli, err := nd.DialContext(ctx, "tcp4", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		return cli, nil
	}
}

func (s *pipeSSHServer) closeAll() {
	s.mu.Lock()
	list := append([]*conc.Nursery(nil), s.nurseries...)
	s.nurseries = nil
	s.mu.Unlock()
	for _, n := range list {
		_ = n.Close()
	}
}

func mustSingleHopForObserverTest(t *testing.T, ep netaddr.Endpoint, layer option.OptionLayer) (plan.HopSpec, plan.HopDigest) {
	t.Helper()
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	pol, err := option.ResolveEffectivePolicy(option.OriginOpenSSHVirtual, ep, layer, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "obs-node", user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	dig, _ := cp.HopDigestAt(0)
	return hop, dig
}

func mustKnownHostsDBForObserver(t *testing.T, dnsRes ports.DNSResolverPort) (*hostkey.KnownHostsDB, string) {
	t.Helper()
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
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS:      rootFS,
		DefaultDir:  sshDir,
		DNSResolver: dnsRes,
	})
	if err != nil {
		t.Fatalf("NewKnownHostsDB: %v", err)
	}
	return db, tmpDir
}

func mustObserverEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint(%q, %d): %v", host, port, err)
	}
	return ep
}

// TestHostTrustObserver_SSHFPTransparencyAndDedup 验证 HostTrustObserver 对 VerifyHostKeyDNS（SSHFP）的完全透明性：
//  1. 包装普通自定义 HostTrustPort（不实现 policyHostTrustVerifier）时，不遮蔽 Dialer.applyFallbackSSHFP 且同步更新/驱逐观测指纹；
//  2. 包装未注入 DNSResolver 的 KnownHostsDB 时，保留全局 known_hosts 校验并允许 Dialer.applyFallbackSSHFP 兜底核验；
//  3. 包装已注入 DNSResolver 的 KnownHostsDB 时，维持单次 SSHFP 查询去重（yes / ask / miss 均精确查询 1 次）。
func TestHostTrustObserver_SSHFPTransparencyAndDedup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var nilObs *assembly.HostTrustObserver
	if nilObs.HandlesVerifyHostKeyDNS() {
		t.Fatal("nil HostTrustObserver 必须返回 HandlesVerifyHostKeyDNS() == false")
	}
	var zeroChk ports.HostTrustCheck
	nilObs.ObserveHostTrustCheck(zeroChk)

	cliSigner, cliPub := newTestEd25519Signer(t)
	hostSigner, hostPub := newTestEd25519Signer(t)
	srv := &pipeSSHServer{hostSigner: hostSigner, authPub: cliSigner.PublicKey()}
	defer srv.closeAll()
	agent := &stubAgentPort{signer: cliSigner, pub: cliPub}

	sum256 := sha256.Sum256(hostPub.WireBlob())
	goodRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})
	badSum := sha256.Sum256([]byte("mismatch-observer-sshfp"))
	badRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: badSum[:], Authenticated: true})

	assertObserverWrappingCustomHostTrust(t, ctx, srv, agent, hostPub, goodRec, badRec)
	assertObserverWrappingKnownHostsNoDNS(t, ctx, srv, agent, hostPub, goodRec)
	assertObserverWrappingKnownHostsWithDNSDedup(t, ctx, srv, agent, hostPub, goodRec)
}

func assertObserverWrappingCustomHostTrust(
	t *testing.T,
	ctx context.Context,
	srv *pipeSSHServer,
	agent ports.SSHAgentPort,
	hostPub ports.PublicKeyInfo,
	goodRec, badRec ports.SSHFPRecord,
) {
	t.Helper()
	simDNS := sim.NewSimDNSResolver(nil)
	counter := &countingSSHFPResolver{inner: simDNS}
	obs := assembly.NewHostTrustObserver(sim.NewSimHostTrust())
	if obs.HandlesVerifyHostKeyDNS() {
		t.Fatal("包装无策略接口的自定义 HostTrustPort 时 HandlesVerifyHostKeyDNS 必须为 false")
	}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   obs,
		DNSResolver: counter,
		Agent:       agent,
		DialContext: srv.dialFunc(t),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	ep := mustObserverEndpoint(t, "obs-custom.example.test", 22)
	layer := option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true)
	hop, dig := mustSingleHopForObserverTest(t, ep, layer)

	// 1. 匹配 SSHFP：通过 Dialer 兜底核验放行，精确查询 1 次且观测缓存记录服务端真实指纹。
	simDNS.SetRecords(ep.Host(), goodRec)
	counter.calls.Store(0)
	conn, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("HostTrustObserver(custom) + SSHFP=yes 拨号失败: %v", err)
	}
	_ = conn.Close()
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("自定义 HostTrustPort 兜底 SSHFP 期望查询 1 次，实际 %d 次", got)
	}
	fp, ok := obs.Lookup(ep)
	if !ok || !fp.Equal(hostPub.Fingerprint()) {
		t.Fatalf("兜底 SSHFP 放行后 HostTrustObserver.Lookup 应记录真实指纹，实际 ok=%v fp=%v", ok, fp)
	}

	// 2. 冲突 SSHFP：拦截并返回 ErrHostKeyMismatch，且立即驱逐先前观测缓存的旧指纹。
	simDNS.SetRecords(ep.Host(), badRec)
	counter.calls.Store(0)
	if _, err := d.DialHop(ctx, hop, dig, nil); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("HostTrustObserver(custom) 冲突 SSHFP 期望 ErrHostKeyMismatch，实际 %v", err)
	}
	if _, ok := obs.Lookup(ep); ok {
		t.Fatal("兜底 SSHFP 冲突后 HostTrustObserver 必须驱逐旧指纹缓存")
	}
}

func assertObserverWrappingKnownHostsNoDNS(
	t *testing.T,
	ctx context.Context,
	srv *pipeSSHServer,
	agent ports.SSHAgentPort,
	hostPub ports.PublicKeyInfo,
	goodRec ports.SSHFPRecord,
) {
	t.Helper()
	simDNS := sim.NewSimDNSResolver(nil)
	counter := &countingSSHFPResolver{inner: simDNS}
	dbNoDNS, tmpDir := mustKnownHostsDBForObserver(t, nil)
	obs := assembly.NewHostTrustObserver(dbNoDNS)
	if obs.HandlesVerifyHostKeyDNS() {
		t.Fatal("包装无 DNSResolver 的 KnownHostsDB 时 HandlesVerifyHostKeyDNS 必须为 false")
	}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   obs,
		DNSResolver: counter,
		Agent:       agent,
		DialContext: srv.dialFunc(t),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	layer := option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true)

	// 1. 未知主机经 Dialer.applyFallbackSSHFP 放行（查询 1 次）并记录观测指纹。
	epSSHFP := mustObserverEndpoint(t, "obs-kh-nodns.example.test", 22)
	simDNS.SetRecords(epSSHFP.Host(), goodRec)
	counter.calls.Store(0)
	hop, dig := mustSingleHopForObserverTest(t, epSSHFP, layer)
	conn, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("HostTrustObserver(KnownHostsDB{DNS:nil}) + SSHFP=yes 拨号失败: %v", err)
	}
	_ = conn.Close()
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("期望兜底 SSHFP 查询 1 次，实际 %d 次", got)
	}
	if fp, ok := obs.Lookup(epSSHFP); !ok || !fp.Equal(hostPub.Fingerprint()) {
		t.Fatalf("观测指纹失配: ok=%v fp=%v", ok, fp)
	}

	// 2. 全局 known_hosts 命中时直接放行，零 DNS 查询。
	epGlobal := mustObserverEndpoint(t, "obs-kh-global.example.test", 22)
	globalPath := filepath.Join(tmpDir, "ssh_known_hosts")
	line := "obs-kh-global.example.test ssh-ed25519 " + base64.StdEncoding.EncodeToString(hostPub.WireBlob()) + "\n"
	if err := os.WriteFile(globalPath, []byte(line), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	globalList, _ := option.ParseKnownHostsList([]string{globalPath})
	counter.calls.Store(0)
	hopG, digG := mustSingleHopForObserverTest(t, epGlobal, layer.WithGlobalKnownHostsFiles(globalList))
	connG, err := d.DialHop(ctx, hopG, digG, nil)
	if err != nil {
		t.Fatalf("全局 known_hosts 放行失败: %v", err)
	}
	_ = connG.Close()
	if got := counter.calls.Load(); got != 0 {
		t.Fatalf("全局 known_hosts 命中时不得触发 SSHFP 查询，实际 %d 次", got)
	}
}

func assertObserverWrappingKnownHostsWithDNSDedup(
	t *testing.T,
	ctx context.Context,
	srv *pipeSSHServer,
	agent ports.SSHAgentPort,
	hostPub ports.PublicKeyInfo,
	goodRec ports.SSHFPRecord,
) {
	t.Helper()
	simDNS := sim.NewSimDNSResolver(nil)
	counter := &countingSSHFPResolver{inner: simDNS}
	dbWithDNS, _ := mustKnownHostsDBForObserver(t, counter)
	obs := assembly.NewHostTrustObserver(dbWithDNS)
	if !obs.HandlesVerifyHostKeyDNS() {
		t.Fatal("包装含 DNSResolver 的 KnownHostsDB 时 HandlesVerifyHostKeyDNS 必须为 true")
	}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:   obs,
		DNSResolver: counter,
		Agent:       agent,
		Interaction: sim.NewSimInteractionPort(true),
		DialContext: srv.dialFunc(t),
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	// 1. VerifyHostKeyDNS=yes：精确查询 1 次并缓存真实指纹。
	epYes := mustObserverEndpoint(t, "obs-dedup-yes.example.test", 22)
	simDNS.SetRecords(epYes.Host(), goodRec)
	counter.calls.Store(0)
	hopYes, digYes := mustSingleHopForObserverTest(t, epYes, option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true))
	connYes, err := d.DialHop(ctx, hopYes, digYes, nil)
	if err != nil {
		t.Fatalf("VerifyHostKeyDNS=yes 失败: %v", err)
	}
	_ = connYes.Close()
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("HostTrustObserver(KnownHostsDB+DNS) yes 期望查询 1 次，实际 %d 次", got)
	}
	if fp, ok := obs.Lookup(epYes); !ok || !fp.Equal(hostPub.Fingerprint()) {
		t.Fatalf("yes 放行后观测指纹失配: ok=%v fp=%v", ok, fp)
	}

	// 2. VerifyHostKeyDNS=ask 与 DNS miss：均精确查询 1 次（杜绝二次查询回归）。
	epAsk := mustObserverEndpoint(t, "obs-dedup-ask.example.test", 22)
	simDNS.SetRecords(epAsk.Host(), goodRec)
	counter.calls.Store(0)
	hopAsk, digAsk := mustSingleHopForObserverTest(t, epAsk, option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAsk).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSAsk))
	connAsk, err := d.DialHop(ctx, hopAsk, digAsk, nil)
	if err != nil {
		t.Fatalf("VerifyHostKeyDNS=ask 失败: %v", err)
	}
	_ = connAsk.Close()
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("HostTrustObserver(KnownHostsDB+DNS) ask 期望查询 1 次，实际 %d 次", got)
	}

	epMiss := mustObserverEndpoint(t, "obs-dedup-miss.example.test", 22)
	counter.calls.Store(0)
	hopMiss, digMiss := mustSingleHopForObserverTest(t, epMiss, option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes))
	if _, err := d.DialHop(ctx, hopMiss, digMiss, nil); !errors.Is(err, ports.ErrHostKeyUnknown) {
		t.Fatalf("SSHFP miss 期望 ErrHostKeyUnknown，实际 %v", err)
	}
	if got := counter.calls.Load(); got != 1 {
		t.Fatalf("HostTrustObserver(KnownHostsDB+DNS) miss 期望查询 1 次，实际 %d 次", got)
	}
}
