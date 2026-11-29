package dial_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// rotatableHostSigner 在首次握手后支持原子切换服务端主机密钥，用于触发真实 SSH_MSG_KEXINIT 重协商掉包验证。
type rotatableHostSigner struct {
	mu     sync.Mutex
	signer ssh.Signer
}

func (r *rotatableHostSigner) current() ssh.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signer
}

func (r *rotatableHostSigner) swap(next ssh.Signer) {
	r.mu.Lock()
	r.signer = next
	r.mu.Unlock()
}

func (r *rotatableHostSigner) PublicKey() ssh.PublicKey { return r.current().PublicKey() }
func (r *rotatableHostSigner) Sign(rnd io.Reader, data []byte) (*ssh.Signature, error) {
	return r.current().Sign(rnd, data)
}
func (r *rotatableHostSigner) SignWithAlgorithm(rnd io.Reader, data []byte, algo string) (*ssh.Signature, error) {
	cur := r.current()
	if as, ok := cur.(ssh.AlgorithmSigner); ok && algo != "" {
		return as.SignWithAlgorithm(rnd, data, algo)
	}
	return cur.Sign(rnd, data)
}

type spyHostTrust struct {
	base ports.HostTrustPort

	mu              sync.Mutex
	calls           int
	ctxErrs         []error
	hadDeadline     []bool
	sawCanceledPost bool
}

func (s *spyHostTrust) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, kh option.KnownHostsList) ([]string, error) {
	return s.base.PreferredAlgorithms(ctx, ep, kh)
}

func (s *spyHostTrust) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	_, hasDL := ctx.Deadline()
	s.mu.Lock()
	s.calls++
	s.ctxErrs = append(s.ctxErrs, ctx.Err())
	s.hadDeadline = append(s.hadDeadline, hasDL)
	if s.calls > 1 && ctx.Err() != nil {
		s.sawCanceledPost = true
	}
	s.mu.Unlock()
	return s.base.VerifyHostKey(ctx, req)
}

func (s *spyHostTrust) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList) error {
	return s.base.RecordHostKey(ctx, ep, key, kh)
}

func (s *spyHostTrust) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func mustSignUserCertWithWindow(t *testing.T, ca ssh.Signer, userPub ssh.PublicKey, principal string, validAfter, validBefore uint64) (*ssh.Certificate, []byte) {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             userPub,
		Serial:          validBefore,
		CertType:        ssh.UserCert,
		KeyId:           "s2-cert-" + principal,
		ValidPrincipals: []string{principal},
		ValidAfter:      validAfter,
		ValidBefore:     validBefore,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return cert, ssh.MarshalAuthorizedKey(cert)
}

// TestDialer_S2_RekeyHostKey_SurvivesCancelAndRejectsSwap 覆盖评审 #53 [P1-1]：
//   - DialHop 返回并取消握手 hsCtx 后，在存活 TransportConn 上触发真实 SSH_MSG_KEXINIT 密钥重协商，
//     VerifyHostKey 收到全新未取消且带截止时间的上下文，连接保持存活且业务流量零中断；
//   - 重协商阶段若对端替换主机密钥（即便新密钥同样写入 known_hosts），仍强制按首握指纹锁定并失败关闭断连。
func TestDialer_S2_RekeyHostKey_SurvivesCancelAndRejectsSwap(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "s2-rekey.example.test", 22)

	t.Run("RealKEXINITRekey_SucceedsAfterDialHopReturns", func(t *testing.T) {
		runRekeySuccessCase(t, ctx, ep, clientSigner, clientPub)
	})
	t.Run("RealKEXINITRekey_SwappedHostKeyFailsClosed", func(t *testing.T) {
		runRekeySwappedHostKeyCase(t, ctx, ep, clientSigner, clientPub)
	})
}

func runRekeySuccessCase(t *testing.T, ctx context.Context, ep netaddr.Endpoint, clientSigner ssh.Signer, clientPub ports.PublicKeyInfo) {
	t.Helper()
	db, _ := newRealKnownHostsDB(t)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.rekeyThreshold = 1024
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	srv.echoTargets["10.0.0.1:8080"] = true
	mustRecordHostKey(t, db, "s2-rekey.example.test", 22, srvPub)

	spy := &spyHostTrust{base: db}
	d := mustNewDialer(t, dial.Config{
		HostTrust:   spy,
		Agent:       &testSignerPort{signer: clientSigner, pub: clientPub},
		DialContext: srv.dialFunc(),
	})
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer())
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tc.Close() }()

	assertEchoAcrossRekey(t, ctx, tc)
	if !tc.IsAlive() {
		t.Fatal("正常密钥重协商后 TransportConn 必须保持存活")
	}
	assertSpySawValidRekey(t, spy)
}

func assertEchoAcrossRekey(t *testing.T, ctx context.Context, tc ports.TransportConn) {
	t.Helper()
	targetHP, _ := netaddr.ParseHostPort("10.0.0.1:8080")
	conn, err := tc.DialTCP(ctx, targetHP)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	chunk := bytes.Repeat([]byte("R"), 1024)
	want := bytes.Repeat(chunk, 8)
	readDone := make(chan error, 1)
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			buf := make([]byte, len(want))
			_, rErr := io.ReadFull(conn, buf)
			if rErr == nil && !bytes.Equal(buf, want) {
				rErr = errors.New("echo mismatch")
			}
			readDone <- rErr
			return nil
		}); gErr != nil {
			return gErr
		}
		for range 8 {
			if _, wErr := conn.Write(chunk); wErr != nil {
				return wErr
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("echo write failed during rekey: %v", err)
	}
	if rErr := <-readDone; rErr != nil {
		t.Fatalf("echo read failed during rekey: %v", rErr)
	}
}

func assertSpySawValidRekey(t *testing.T, spy *spyHostTrust) {
	t.Helper()
	if spy.callCount() < 2 {
		t.Fatalf("应已触发至少 1 次重协商主机密钥核验（总计 >=2 次），实际 %d 次", spy.callCount())
	}
	spy.mu.Lock()
	sawCanceled := spy.sawCanceledPost
	postHadDL := len(spy.hadDeadline) >= 2 && spy.hadDeadline[1]
	spy.mu.Unlock()
	if sawCanceled {
		t.Fatal("重协商阶段 VerifyHostKey 收到已取消上下文（仍残留绑定握手 hsCtx）")
	}
	if !postHadDL {
		t.Fatal("重协商阶段 VerifyHostKey 上下文须具备有界截止时间")
	}
}

func runRekeySwappedHostKeyCase(t *testing.T, ctx context.Context, ep netaddr.Endpoint, clientSigner ssh.Signer, clientPub ports.PublicKeyInfo) {
	t.Helper()
	db, _ := newRealKnownHostsDB(t)
	key1, _, _, pub1 := generateTestEd25519Key(t, "")
	key2, _, _, pub2 := generateTestEd25519Key(t, "")
	rot := &rotatableHostSigner{signer: key1}

	srv, _ := newLoopbackSSHSpec(t)
	srv.hostSigner = rot
	srv.rekeyThreshold = 512
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	srv.echoTargets["10.0.0.1:8080"] = true
	// 故意将两把密钥都写入 known_hosts：验证重协商期即便新密钥也在 known_hosts，只要偏离首握指纹仍必须失败关闭。
	mustRecordHostKey(t, db, "s2-rekey.example.test", 22, pub1)
	mustRecordHostKey(t, db, "s2-rekey.example.test", 22, pub2)

	d := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		Agent:       &testSignerPort{signer: clientSigner, pub: clientPub},
		DialContext: srv.dialFunc(),
	})
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer())
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tc.Close() }()

	rot.swap(key2)
	targetHP, _ := netaddr.ParseHostPort("10.0.0.1:8080")
	if conn, cErr := tc.DialTCP(ctx, targetHP); cErr == nil {
		chunk := bytes.Repeat([]byte("X"), 1024)
		for range 6 {
			if _, wErr := conn.Write(chunk); wErr != nil {
				break
			}
		}
		_ = conn.Close()
	}
	rawTC, ok := tc.(*dial.TransportConn)
	if !ok {
		t.Fatal("DialHop 应返回 *dial.TransportConn")
	}
	select {
	case <-rawTC.WaitDone():
	case <-time.After(3 * time.Second):
		t.Fatal("重协商期对端替换主机密钥必须立即失败关闭并断开连接")
	}
}

// TestDialer_S2_ForwardAgent_CancelNoLeak_ConflictAndSequentialReuse 覆盖评审 #52/#53 [P0-3]/[P1-2] 与 Q2 裁决：
//   - 会话启动途中取消（服务端卡在 env 请求，auth-agent-req 已批准）绝不遗留永久 ForwardAgent epoch；
//   - 同连接并发不同 AgentSpec 失败关闭返回 ErrPermissionDenied，原会话路由不受篡改；
//   - 同连接并发相同 AgentSpec 允许共享；串行切换不同 AgentSpec（含 "$SSH_AUTH_SOCK"）正常复用；
//   - ForwardAgent="none" 失败关闭返回 ErrInvalidArgument；IdentityAgent=none 下 "$SSH_AUTH_SOCK" 拒绝转发。
func TestDialer_S2_ForwardAgent_CancelNoLeak_ConflictAndSequentialReuse(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "s2-fa.example.test", 22)
	db, _ := newRealKnownHostsDB(t)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	srv.allowAuthAgentReq = true
	srv.hangEnv = true
	srv.envEntered = make(chan struct{}, 2)
	srv.serverConnCh = make(chan *ssh.ServerConn, 2)
	mustRecordHostKey(t, db, "s2-fa.example.test", 22, srvPub)

	pipeN, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = pipeN.Close() }()

	agStub := &forwardAgentStub{
		signer: clientSigner,
		pub:    clientPub,
		onDial: func(_ context.Context, _ algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = pipeN.Go(func(context.Context) error {
				defer func() { _ = c2.Close() }()
				_, _ = io.Copy(c2, c2)
				return nil
			})
			return c1, nil
		},
	}
	idAgent, err := option.ParseIdentityAgent("/run/hop-default.sock")
	if err != nil {
		t.Fatalf("ParseIdentityAgent: %v", err)
	}
	d := mustNewDialer(t, dial.Config{HostTrust: db, Agent: agStub, DialContext: srv.dialFunc()})
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithForwardAgent(true).WithIdentityAgent(idAgent))
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tc.Close() }()
	sConn := <-srv.serverConnCh

	// 1. P0-3：auth-agent-req@openssh.com 获批后服务端阻塞在 env 请求，此时取消 StartShell -> 必须即时撤权，零 epoch 泄漏。
	cancelCtx, cancel := context.WithCancel(ctx)
	sessCancel, err := tc.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession(cancel): %v", err)
	}
	startErrCh := make(chan error, 1)
	_ = pipeN.Go(func(context.Context) error {
		startErrCh <- sessCancel.StartShell(cancelCtx, ports.ExecStreams{
			ForwardAgent: algebraic.Some(mustParseAgentSpec(t, "default")),
			Env:          map[string]string{"HOLD": "1"},
		})
		return nil
	})
	<-srv.envEntered
	cancel()
	if sErr := <-startErrCh; !errors.Is(sErr, context.Canceled) {
		t.Fatalf("取消 StartShell 期望 context.Canceled，实际 %v", sErr)
	}
	_ = sessCancel.Close()
	if _, _, oErr := sConn.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("取消启动的会话绝不可遗留 ForwardAgent epoch，实际 %v", oErr)
	}

	// 2. Q2 / P1-2：会话 1 绑定 /run/deploy.sock；并发会话 2 请求 default 须返回 ErrPermissionDenied 且不篡改会话 1 路由。
	sess1, in1 := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "/run/deploy.sock"))
	sessConflict, err := tc.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession(conflict): %v", err)
	}
	if cErr := sessConflict.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(mustParseAgentSpec(t, "default"))}); !errors.Is(cErr, ports.ErrPermissionDenied) {
		t.Fatalf("同连接并发冲突 ForwardAgent 须返回 ErrPermissionDenied，实际 %v", cErr)
	}
	_ = sessConflict.Close()
	// 相同路径的并发会话 3 允许共享。
	sessSame, inSame := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "/run/deploy.sock"))
	openAndEchoAgentChannel(t, sConn, pipeN, "deploy-ping")
	_ = in1.Close()
	_, _ = sess1.Wait(ctx)
	_ = sess1.Close()
	_ = inSame.Close()
	_, _ = sessSame.Wait(ctx)
	_ = sessSame.Close()

	// 3. 串行切换到 "$SSH_AUTH_SOCK" 成功复用连接并继承跳板 IdentityAgent；"none" 失败关闭返回 ErrInvalidArgument。
	sessSeq, inSeq := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "$SSH_AUTH_SOCK"))
	openAndEchoAgentChannel(t, sConn, pipeN, "seq-default-ping")
	_ = inSeq.Close()
	_, _ = sessSeq.Wait(ctx)
	_ = sessSeq.Close()

	sessBad, err := tc.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession(none): %v", err)
	}
	if bErr := sessBad.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(mustParseAgentSpec(t, "none"))}); !errors.Is(bErr, ports.ErrInvalidArgument) {
		t.Fatalf("ForwardAgent=none 须返回 ErrInvalidArgument，实际 %v", bErr)
	}
	_ = sessBad.Close()

	agStub.mu.Lock()
	gotSpecs := slices.Clone(agStub.dialSpec)
	agStub.mu.Unlock()
	if len(gotSpecs) != 2 || gotSpecs[0] != "/run/deploy.sock" || gotSpecs[1] != "/run/hop-default.sock" {
		t.Fatalf("代理拨号序列不符: got=%v want=[/run/deploy.sock /run/hop-default.sock]", gotSpecs)
	}

	// 4. IdentityAgent=none 时 "$SSH_AUTH_SOCK" 须遵守禁用策略，不按字面路径拨号。
	noneIA, err := option.ParseIdentityAgent("none")
	if err != nil {
		t.Fatalf("ParseIdentityAgent(none): %v", err)
	}
	srvNone, srvNonePub := newLoopbackSSHSpec(t)
	srvNone.password = "pw-none"
	srvNone.allowAuthAgentReq = true
	srvNone.serverConnCh = make(chan *ssh.ServerConn, 1)
	epNone := tck.MustEndpoint(t, "s2-fa-none.example.test", 22)
	mustRecordHostKey(t, db, "s2-fa-none.example.test", 22, srvNonePub)
	vault := sim.NewSimVault(sim.NewSeededRand(7))
	pwRef := tck.MustRef(t, "sim", "pw-none")
	putSimSecret(t, ctx, vault, pwRef, "pw-none")
	dNone := mustNewDialer(t, dial.Config{HostTrust: db, Vault: vault, Agent: agStub, DialContext: srvNone.dialFunc()})
	pwAuth := mustPasswordAuth(t, pwRef)
	hNone, dgNone := mustSingleHopPlan(t, epNone, pwAuth, option.UnsetOptionLayer().WithForwardAgent(true).WithIdentityAgent(noneIA))
	tcNone, err := dNone.DialHop(ctx, hNone, dgNone, nil)
	if err != nil {
		t.Fatalf("DialHop(none): %v", err)
	}
	defer func() { _ = tcNone.Close() }()
	sConnNone := <-srvNone.serverConnCh
	sessNone, inNone := startForwardAgentShell(t, ctx, tcNone, mustParseAgentSpec(t, "$SSH_AUTH_SOCK"))
	if _, _, oErr := sConnNone.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("IdentityAgent=none 下 $SSH_AUTH_SOCK 必须禁止代理转发，实际 %v", oErr)
	}
	_ = inNone.Close()
	_, _ = sessNone.Wait(ctx)
	_ = sessNone.Close()
}

// TestDialer_S2_AgentFirstPriority_ZeroPassphrasePrompt 覆盖评审 #53 [P1-3]：
// 当认证编排顺序为 [AuthAgent, AuthPrivateKey(默认加密 ~/.ssh/id_* 与老式 PEM)] 时，
// 必须先呈递 ssh-agent 中的 work_key，在零口令弹窗的前提下直接完成认证；显式 -i 时仍保持私钥优先。
func TestDialer_S2_AgentFirstPriority_ZeroPassphrasePrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	workKey, _, _, _ := generateTestEd25519Key(t, "")
	_, _, encDefaultOpenSSH, _ := generateTestEd25519Key(t, "default-pass")
	legacyRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	legacyEncPEM := encryptLegacyPKCS1PEM(t, legacyRSA, "legacy-pass")

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{workKey.PublicKey()}
	db, dir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "s2-agent-first.example.test", 22)
	mustRecordHostKey(t, db, "s2-agent-first.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_default_enc", encDefaultOpenSSH)
	writeScopedFile(t, dir, "id_default_legacy", legacyEncPEM)

	ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"must-not-prompt"}}
	d := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		Agent:       newMultiKeyAgentStub(t, workKey),
		Interaction: ui,
		DialContext: srv.dialFunc(),
	})
	authDefault := mustAuthComposite(t,
		mustAgentAuth(t),
		mustPrivateKeysAuth(t, []string{dir.String() + "/id_default_enc", dir.String() + "/id_default_legacy"}, nil, algebraic.None[inventory.KeyPassphraseBinding]()),
	)
	assertDialSucceeds(t, ctx, d, ep, authDefault, option.UnsetOptionLayer())
	if ui.secretPromptCount() != 0 {
		t.Fatalf("AuthAgent 优先于默认加密私钥时应零弹窗通过 work_key 认证，实际弹窗 %d 次", ui.secretPromptCount())
	}
}

// TestDialer_S2_ExpiredAgentCert_DoesNotShadowFreshDiskCert 覆盖评审 #53 [P1-4]：
//  1. ssh-agent 先列出过期旧证再列普通私钥 K，磁盘提供新 CertificateFile -> 用代理普通私钥配对新证，零弹窗认证成功；
//  2. ssh-agent 仅含过期旧证（无普通私钥 K），磁盘有本地私钥 K 与新 <key>-cert.pub -> 回退本地私钥配对新证认证成功；
//  3. ssh-agent 仅含过期旧证，磁盘有加密私钥 K 与新 CertificateFile -> 回退 LazyPassphraseSigner 配对新证认证成功。
func TestDialer_S2_ExpiredAgentCert_DoesNotShadowFreshDiskCert(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	userKey, plainPEM, encPEM, _ := generateTestEd25519Key(t, "fresh-pass")
	caKey, _, _, _ := generateTestEd25519Key(t, "")
	expiredCert, _ := mustSignUserCertWithWindow(t, caKey, userKey.PublicKey(), "ops", 1, 2)
	freshCert, freshCertBytes := mustSignUserCertWithWindow(t, caKey, userKey.PublicKey(), "ops", 1, ssh.CertTimeInfinity)
	expiredCertSigner, err := ssh.NewCertSigner(expiredCert, userKey)
	if err != nil {
		t.Fatalf("NewCertSigner(expired): %v", err)
	}
	_ = freshCert

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.trustedUserCA = caKey.PublicKey()
	db, dir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "s2-cert-shadow.example.test", 22)
	mustRecordHostKey(t, db, "s2-cert-shadow.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_enc", encPEM)
	writeScopedFile(t, dir, "id_plain", plainPEM)
	writeScopedFile(t, dir, "id_plain-cert.pub", freshCertBytes)
	writeScopedFile(t, dir, "fresh-cert.pub", freshCertBytes)

	// 场景 1：代理列表为 [ExpiredCert(K), Plain(K)] + 显式 CertificateFile=fresh-cert.pub -> 零弹窗走代理 Plain(K)+fresh-cert.pub。
	ui1 := &scriptInteractionStub{canInteract: true, secretReplies: []string{"must-not-prompt"}}
	d1 := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		Agent:       newMultiKeyAgentStub(t, expiredCertSigner, userKey),
		Interaction: ui1,
		DialContext: srv.dialFunc(),
	})
	auth1 := mustAuthComposite(t,
		mustPrivateKeysAuth(t, []string{dir.String() + "/id_enc"}, []string{dir.String() + "/fresh-cert.pub"}, algebraic.None[inventory.KeyPassphraseBinding]()),
		mustAgentAuth(t),
	)
	assertDialSucceeds(t, ctx, d1, ep, auth1, option.UnsetOptionLayer())
	if ui1.secretPromptCount() != 0 {
		t.Fatalf("代理含普通私钥 K 时应配对新证书且 0 弹窗，实际 %d 次", ui1.secretPromptCount())
	}

	// 场景 2：代理仅含 [ExpiredCert(K)]（无普通 K）+ 本地未加密 id_plain + 旁路 id_plain-cert.pub -> 回退本地私钥配对新证。
	d2 := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		Agent:       newMultiKeyAgentStub(t, expiredCertSigner),
		DialContext: srv.dialFunc(),
	})
	auth2 := mustAuthComposite(t,
		mustPrivateKeyAuth(t, dir.String()+"/id_plain", "", algebraic.None[inventory.KeyPassphraseBinding]()),
		mustAgentAuth(t),
	)
	assertDialSucceeds(t, ctx, d2, ep, auth2, option.UnsetOptionLayer())

	// 场景 3：代理仅含 [ExpiredCert(K)] + 本地加密 id_enc + 显式 fresh-cert.pub -> 回退 LazyPassphraseSigner 配对新证。
	ui3 := &scriptInteractionStub{canInteract: true, secretReplies: []string{"fresh-pass"}}
	d3 := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		Agent:       newMultiKeyAgentStub(t, expiredCertSigner),
		Interaction: ui3,
		DialContext: srv.dialFunc(),
	})
	auth3 := mustAuthComposite(t,
		mustPrivateKeysAuth(t, []string{dir.String() + "/id_enc"}, []string{dir.String() + "/fresh-cert.pub"}, algebraic.None[inventory.KeyPassphraseBinding]()),
		mustAgentAuth(t),
	)
	assertDialSucceeds(t, ctx, d3, ep, auth3, option.UnsetOptionLayer())
	if ui3.secretPromptCount() != 1 {
		t.Fatalf("代理仅含过期旧证时应触发 1 次惰性口令解密配对新证，实际 %d 次", ui3.secretPromptCount())
	}
}

// TestDialer_S2_CertificateFile_EnvExpansion_NeverProbesCWD 覆盖评审 #53 [P1-5]：
// 在当前工作目录预埋恶意损坏的 ./${CERT_DIR}/id-cert.pub 与 ./${UNSET_CERT_DIR}/id-cert.pub：
//  1. 已设置 CERT_DIR 时必须展开并加载真实目录中的证书，绝不探测 CWD 中的恶意文件；
//  2. 未设置 UNSET_CERT_DIR 时必须立即失败关闭返回 ErrInvalidArgument，绝不回退读取 CWD 恶意文件。
func TestDialer_S2_CertificateFile_EnvExpansion_NeverProbesCWD(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	userKey, _, _, _ := generateTestEd25519Key(t, "")
	caKey, _, _, _ := generateTestEd25519Key(t, "")
	_, freshCertBytes := mustSignUserCertWithWindow(t, caKey, userKey.PublicKey(), "ops", 1, ssh.CertTimeInfinity)

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.trustedUserCA = caKey.PublicKey()
	db, realCertDir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "s2-cert-env.example.test", 22)
	mustRecordHostKey(t, db, "s2-cert-env.example.test", 22, srvPub)
	writeScopedFile(t, realCertDir, "id-cert.pub", freshCertBytes)

	// 在临时 CWD 下植入两个恶意损坏的字面模板目录文件，若发生相对路径回退探测必导致解析失败或误加载。
	cwd := t.TempDir()
	for _, literalDir := range []string{"${CERT_DIR}", "${UNSET_CERT_DIR}"} {
		rogueDir := filepath.Join(cwd, literalDir)
		if err := os.MkdirAll(rogueDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", rogueDir, err)
		}
		if err := os.WriteFile(filepath.Join(rogueDir, "id-cert.pub"), []byte("corrupt-rogue-cwd-cert"), 0o600); err != nil {
			t.Fatalf("WriteFile(rogue): %v", err)
		}
	}
	t.Chdir(cwd)

	env := &envMapStub{
		vars: map[string]string{"CERT_DIR": realCertDir.String()},
		home: realCertDir.String(),
		user: "ops",
	}
	d := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		Env:         env,
		Agent:       newMultiKeyAgentStub(t, userKey),
		DialContext: srv.dialFunc(),
	})

	certListOK, err := option.ParsePathListEntries([]string{"${CERT_DIR}/id-cert.pub"})
	if err != nil {
		t.Fatalf("ParsePathListEntries(ok): %v", err)
	}
	assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithCertificateFiles(certListOK))

	certListUnset, err := option.ParsePathListEntries([]string{"${UNSET_CERT_DIR}/id-cert.pub"})
	if err != nil {
		t.Fatalf("ParsePathListEntries(unset): %v", err)
	}
	hopUnset, digUnset := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithCertificateFiles(certListUnset))
	if _, dErr := d.DialHop(ctx, hopUnset, digUnset, nil); !errors.Is(dErr, ports.ErrInvalidArgument) {
		t.Fatalf("未设置 ${UNSET_CERT_DIR} 须返回 ErrInvalidArgument 且不得探测 CWD，实际 %v", dErr)
	}
}

// TestDialer_S2_ActiveChannels_CanonicalTUNMetadata 覆盖评审 #53 [P2-4]（dial 侧）：
// 校验 TransportConn.OpenTUN 登记的 ActiveChannels 快照使用规范 OpenSSH TUN 名（"tun0" / "tunany"），
// 不再输出非规范 "point-to-point:0" 字符串，确保与 mux ControlMaster -O channels 去重键严格对齐。
func TestDialer_S2_ActiveChannels_CanonicalTUNMetadata(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "s2-tun-meta.example.test", 22)
	db, _ := newRealKnownHostsDB(t)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	mustRecordHostKey(t, db, "s2-tun-meta.example.test", 22, srvPub)

	d := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		Agent:       &testSignerPort{signer: clientSigner, pub: clientPub},
		DialContext: srv.dialFunc(),
	})
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer())
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tc.Close() }()

	tunFixed, err := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	if err != nil {
		t.Fatalf("NewTUNSpec(0,0): %v", err)
	}
	tunAny, err := ports.NewTUNSpec(ports.TUNModePointToPoint, ports.TUNUnitAny, 2)
	if err != nil {
		t.Fatalf("NewTUNSpec(any,2): %v", err)
	}
	ch1, err := tc.OpenTUN(ctx, tunFixed)
	if err != nil {
		t.Fatalf("OpenTUN(0,0): %v", err)
	}
	defer func() { _ = ch1.Close() }()
	ch2, err := tc.OpenTUN(ctx, tunAny)
	if err != nil {
		t.Fatalf("OpenTUN(any,2): %v", err)
	}
	defer func() { _ = ch2.Close() }()

	snap, err := ports.QueryConnActiveChannels(ctx, tc)
	if err != nil {
		t.Fatalf("QueryConnActiveChannels: %v", err)
	}
	fwds := snap.Forwards()
	if len(fwds) != 2 {
		t.Fatalf("期望 2 条 TUN 活跃记录，实际 %d: %+v", len(fwds), fwds)
	}
	if fwds[0].Direction() != "tun" || fwds[0].BindAddr() != "tun0" || fwds[0].TargetAddr() != "tun0" || fwds[0].BoundAddr() != "tun0" {
		t.Fatalf("TUN(0,0) 快照元数据不规范: %+v", fwds[0])
	}
	if fwds[1].Direction() != "tun" || fwds[1].BindAddr() != "tunany" || fwds[1].TargetAddr() != "tun2" || fwds[1].BoundAddr() != "tunany" {
		t.Fatalf("TUN(any,2) 快照元数据不规范: %+v", fwds[1])
	}
}
