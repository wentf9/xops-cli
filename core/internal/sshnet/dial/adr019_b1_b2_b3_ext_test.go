package dial_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type multiKeyAgentStub struct {
	mu      sync.Mutex
	signers map[string]ssh.Signer
	order   []ports.PublicKeyInfo
	signCnt atomic.Int32
}

func newMultiKeyAgentStub(t *testing.T, signers ...ssh.Signer) *multiKeyAgentStub {
	t.Helper()
	st := &multiKeyAgentStub{signers: make(map[string]ssh.Signer, len(signers))}
	for _, s := range signers {
		info, err := keysigner.PublicKeyInfoFromSSH(s.PublicKey())
		if err != nil {
			t.Fatalf("PublicKeyInfoFromSSH: %v", err)
		}
		st.signers[info.Fingerprint().String()] = s
		st.order = append(st.order, info)
	}
	return st
}

func (a *multiKeyAgentStub) DialAgent(context.Context, algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (a *multiKeyAgentStub) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]ports.PublicKeyInfo, len(a.order))
	copy(out, a.order)
	return out, nil
}

func (a *multiKeyAgentStub) SignWithAgent(_ context.Context, _ algebraic.Option[inventory.AgentSpec], fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
	a.mu.Lock()
	s := a.signers[fp.String()]
	a.mu.Unlock()
	if s == nil {
		var zero ports.Signature
		return zero, ports.ErrNotFound
	}
	a.signCnt.Add(1)
	var (
		sig *ssh.Signature
		err error
	)
	if as, ok := s.(ssh.AlgorithmSigner); ok && algo != "" {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = s.Sign(rand.Reader, data)
	}
	if err != nil {
		var zero ports.Signature
		return zero, err
	}
	return ports.NewSignature(sig.Format, sig.Blob)
}

type scriptInteractionStub struct {
	canInteract    bool
	canAskpass     bool
	confirmOK      bool
	textReply      string
	secretReplies  []string
	secretErr      error
	onPromptSecret func(ctx context.Context, req ports.SecretPromptRequest, attempt int) (string, error)
	onConfirm      func(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error)

	mu            sync.Mutex
	secretReqs    []ports.SecretPromptRequest
	confirmReqs   []ports.ConfirmRequest
	promptAttempt int
}

var (
	_ ports.InteractionPort     = (*scriptInteractionStub)(nil)
	_ ports.SecretPromptCapable = (*scriptInteractionStub)(nil)
)

func (p *scriptInteractionStub) CanInteract() bool     { return p.canInteract }
func (p *scriptInteractionStub) CanPromptSecret() bool { return p.canInteract || p.canAskpass }

func (p *scriptInteractionStub) canUsePrompt(allowAskpass bool) bool {
	return p.canInteract || (p.canAskpass && allowAskpass)
}

func (p *scriptInteractionStub) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	p.mu.Lock()
	p.confirmReqs = append(p.confirmReqs, req)
	cb := p.onConfirm
	p.mu.Unlock()
	if !p.canUsePrompt(req.AllowAskpass()) {
		return security.VerdictDeny, ports.ErrInteractionUnavailable
	}
	if cb != nil {
		return cb(ctx, req)
	}
	if p.confirmOK {
		return security.VerdictAllow, nil
	}
	return security.VerdictDeny, nil
}

func (p *scriptInteractionStub) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}

func (p *scriptInteractionStub) PromptText(_ context.Context, _ ports.TextPromptRequest) (string, error) {
	if !p.canInteract {
		return "", ports.ErrInteractionUnavailable
	}
	return p.textReply, nil
}

// PromptSecret 按预设脚本应答或回调，并校验无 TTY 时严格仅在 AllowAskpass=true 放行。
//
//xops:syncclosure
//xops:borrowed
func (p *scriptInteractionStub) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	p.mu.Lock()
	p.promptAttempt++
	attempt := p.promptAttempt
	p.secretReqs = append(p.secretReqs, req)
	cb := p.onPromptSecret
	replies := p.secretReplies
	fixedErr := p.secretErr
	p.mu.Unlock()

	if !p.canUsePrompt(req.AllowAskpass()) {
		return ports.ErrInteractionUnavailable
	}
	var reply string
	var err error
	switch {
	case cb != nil:
		reply, err = cb(ctx, req, attempt)
	case fixedErr != nil:
		err = fixedErr
	case len(replies) > 0:
		idx := min(attempt-1, len(replies)-1)
		reply = replies[idx]
	}
	if err != nil {
		return err
	}
	return secret.WithBytes([]byte(reply), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (p *scriptInteractionStub) secretPromptCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.secretReqs)
}

func (p *scriptInteractionStub) allSecretReqsAllowAskpass() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.secretReqs {
		if !r.AllowAskpass() {
			return false
		}
	}
	return len(p.secretReqs) > 0
}

func generateTestRSA2048Key(t *testing.T, passphrase string) (ssh.Signer, []byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	return signer, pem.EncodeToMemory(encBlock), encryptLegacyPKCS1PEM(t, priv, passphrase)
}

func encryptLegacyPKCS1PEM(t *testing.T, priv *rsa.PrivateKey, passphrase string) []byte {
	t.Helper()
	der := x509.MarshalPKCS1PrivateKey(priv)
	pad := aes.BlockSize - (len(der) % aes.BlockSize)
	padded := append(append([]byte(nil), der...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatalf("rand.Read(iv): %v", err)
	}
	var seed []byte
	seed = append(seed, []byte(passphrase)...)
	seed = append(seed, iv[:8]...)
	key := md5.Sum(seed)
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
	return pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-128-CBC," + strings.ToUpper(hex.EncodeToString(iv)),
		},
		Bytes: out,
	})
}

func mustInteractiveKIAuth(t *testing.T) inventory.AuthMethod {
	t.Helper()
	rule, err := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{PromptPattern: "^NeverMatchesPrompt$"})
	if err != nil {
		t.Fatalf("NewRuleLoginPassword: %v", err)
	}
	ki, err := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))
	if err != nil {
		t.Fatalf("NewAuthKeyboardInteractive: %v", err)
	}
	return ki
}

func mustAuthComposite(t *testing.T, methods ...inventory.AuthMethod) inventory.AuthMethod {
	t.Helper()
	if len(methods) == 0 {
		t.Fatal("empty methods")
	}
	c, err := inventory.NewAuthComposite(algebraic.NewNonEmpty(methods[0], methods[1:]...))
	if err != nil {
		t.Fatalf("NewAuthComposite: %v", err)
	}
	return c
}

func mustPrivateKeysAuth(t *testing.T, keyPaths, certPaths []string, pass algebraic.Option[inventory.KeyPassphraseBinding]) inventory.AuthMethod {
	t.Helper()
	if len(keyPaths) == 0 {
		t.Fatal("empty keyPaths")
	}
	kps := make([]inventory.KeyPathSpec, 0, len(keyPaths))
	for _, raw := range keyPaths {
		kp, err := inventory.ParseKeyPathSpec(raw)
		if err != nil {
			t.Fatalf("ParseKeyPathSpec(%s): %v", raw, err)
		}
		kps = append(kps, kp)
	}
	cps := make([]inventory.CertPathSpec, 0, len(certPaths))
	for _, raw := range certPaths {
		cp, err := inventory.ParseCertPathSpec(raw)
		if err != nil {
			t.Fatalf("ParseCertPathSpec(%s): %v", raw, err)
		}
		cps = append(cps, cp)
	}
	auth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kps[0], kps[1:]...), pass, cps)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	return auth
}

func mustNewDialer(t *testing.T, cfg dial.Config) *dial.Dialer {
	t.Helper()
	d, err := dial.NewDialer(cfg)
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	return d
}

func mustRecordHostKey(t *testing.T, db ports.HostTrustPort, host string, port uint16, pub ports.PublicKeyInfo) {
	t.Helper()
	ep := tck.MustEndpoint(t, host, port)
	if err := db.RecordHostKey(context.Background(), ep, pub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey(%s): %v", ep, err)
	}
}

func TestDialer_B1_UnifiedMerge_OrderAndDedup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	keyA, _, encA, _ := generateTestEd25519Key(t, "pass-A")
	keyB, plainB, _, _ := generateTestEd25519Key(t, "")
	keyC, _, _, _ := generateTestEd25519Key(t, "")
	dummyKS, _, _, dummyPub := generateTestEd25519Key(t, "")

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{keyC.PublicKey()}
	var offered []string
	srv.onPublicKey = func(pub ssh.PublicKey) {
		offered = append(offered, keysigner.FingerprintOfSSHKey(pub).String())
	}

	db, dir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "b1-merge.example.test", 22)
	mustRecordHostKey(t, db, "b1-merge.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_a", encA)
	writeScopedFile(t, dir, "id_b", plainB)

	ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"should-never-prompt"}}
	d := mustNewDialer(t, dial.Config{
		HostTrust:   db,
		ReadFS:      osfs.NewOperatorReadFS(),
		KeySigner:   &testSignerPort{signer: dummyKS, pub: dummyPub}, // ReadFS!=nil 时不得短路
		Agent:       newMultiKeyAgentStub(t, keyC, keyA),
		Interaction: ui,
		DialContext: srv.dialFunc(),
	})
	auth := mustAuthComposite(t,
		mustPrivateKeysAuth(t, []string{dir.String() + "/id_a", dir.String() + "/id_b"}, nil, algebraic.None[inventory.KeyPassphraseBinding]()),
		mustAgentAuth(t),
	)
	assertDialSucceeds(t, ctx, d, ep, auth, option.UnsetOptionLayer())
	if ui.secretPromptCount() != 0 {
		t.Fatalf("已在 ssh-agent 中的加密磁盘密钥 id_a 不得弹窗解密，实际弹窗 %d 次", ui.secretPromptCount())
	}
	want := []string{
		keysigner.FingerprintOfSSHKey(keyA.PublicKey()).String(),
		keysigner.FingerprintOfSSHKey(keyB.PublicKey()).String(),
		keysigner.FingerprintOfSSHKey(keyC.PublicKey()).String(),
	}
	if len(offered) != len(want) || offered[0] != want[0] || offered[1] != want[1] || offered[2] != want[2] {
		t.Fatalf("统一公钥顺序与全局去重不符：got=%v want=%v", offered, want)
	}
}

func TestDialer_B1_AutoCert_IdentitiesOnly_MCP_BatchMode(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("AutoDiscoverSidecarCert_AndMalformedFailClosed", func(t *testing.T) {
		userKey, plainPEM, _, _ := generateTestEd25519Key(t, "")
		caKey, _, _, _ := generateTestEd25519Key(t, "")
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.trustedUserCA = caKey.PublicKey()

		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b1-cert.example.test", 22)
		mustRecordHostKey(t, db, "b1-cert.example.test", 22, srvPub)
		writeScopedFile(t, dir, "id_auto", plainPEM)
		writeScopedFile(t, dir, "id_auto-cert.pub", mustSignTestUserCert(t, caKey, userKey.PublicKey(), "ops"))

		d := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), DialContext: srv.dialFunc()})
		assertDialSucceeds(t, ctx, d, ep, mustPrivateKeyAuth(t, dir.String()+"/id_auto", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())

		writeScopedFile(t, dir, "id_bad", plainPEM)
		writeScopedFile(t, dir, "id_bad-cert.pub", []byte("not-a-valid-ssh-cert"))
		hop, dig := mustSingleHopPlan(t, ep, mustPrivateKeyAuth(t, dir.String()+"/id_bad", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())
		if _, dErr := d.DialHop(ctx, hop, dig, nil); !errors.Is(dErr, ports.ErrAuthFailed) {
			t.Fatalf("损坏的自动发现证书必须返回 ErrAuthFailed，实际 %v", dErr)
		}
	})

	t.Run("IdentitiesOnly_PubOnlyHardwareKey", func(t *testing.T) {
		hwKey, _, _, _ := generateTestEd25519Key(t, "")
		otherKey, _, _, _ := generateTestEd25519Key(t, "")
		caKey, _, _, _ := generateTestEd25519Key(t, "")

		srv, srvPub := newLoopbackSSHSpec(t)
		srv.trustedUserCA = caKey.PublicKey()
		var offered []string
		srv.onPublicKey = func(pub ssh.PublicKey) {
			offered = append(offered, keysigner.FingerprintOfSSHKey(pub).String())
		}
		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b1-hw.example.test", 22)
		mustRecordHostKey(t, db, "b1-hw.example.test", 22, srvPub)
		writeScopedFile(t, dir, "hw.pub", ssh.MarshalAuthorizedKey(hwKey.PublicKey()))
		writeScopedFile(t, dir, "hw-cert.pub", mustSignTestUserCert(t, caKey, hwKey.PublicKey(), "ops"))

		d := mustNewDialer(t, dial.Config{
			HostTrust:   db,
			ReadFS:      osfs.NewOperatorReadFS(),
			Agent:       newMultiKeyAgentStub(t, otherKey, hwKey),
			DialContext: srv.dialFunc(),
		})
		layer := option.UnsetOptionLayer().WithIdentitiesOnly(true)
		auth := mustAuthComposite(t, mustPrivateKeyAuth(t, dir.String()+"/hw.pub", "", algebraic.None[inventory.KeyPassphraseBinding]()), mustAgentAuth(t))
		assertDialSucceeds(t, ctx, d, ep, auth, layer)
		if len(offered) != 1 {
			t.Fatalf("IdentitiesOnly=yes 仅允许呈递匹配的硬件密钥证书，实际呈递 %d 枚：%v", len(offered), offered)
		}
	})

	t.Run("MCP_NoReadFS_IdentitiesOnly_ZeroAgentKeys", func(t *testing.T) {
		agentKey, _, _, _ := generateTestEd25519Key(t, "")
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{agentKey.PublicKey()}
		var offeredCnt atomic.Int32
		srv.onPublicKey = func(ssh.PublicKey) { offeredCnt.Add(1) }

		db, _ := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b1-mcp.example.test", 22)
		mustRecordHostKey(t, db, "b1-mcp.example.test", 22, srvPub)
		d := mustNewDialer(t, dial.Config{HostTrust: db, Agent: newMultiKeyAgentStub(t, agentKey), DialContext: srv.dialFunc()})
		hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithIdentitiesOnly(true))
		if _, dErr := d.DialHop(ctx, hop, dig, nil); !errors.Is(dErr, ports.ErrSignerUnavailable) {
			t.Fatalf("MCP 无 ReadFS + IdentitiesOnly=yes 须返回 ErrSignerUnavailable，实际 %v", dErr)
		}
		if offeredCnt.Load() != 0 {
			t.Fatalf("MCP 隔离铁律遭破坏：呈递了 %d 枚 Agent 公钥", offeredCnt.Load())
		}
	})

	t.Run("BatchMode_UnboundEncryptedKey_SkipsCleanly", func(t *testing.T) {
		_, _, encPEM, _ := generateTestEd25519Key(t, "secret-pass")
		plainKey, plainPEM, _, _ := generateTestEd25519Key(t, "")
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{plainKey.PublicKey()}

		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b1-batch.example.test", 22)
		mustRecordHostKey(t, db, "b1-batch.example.test", 22, srvPub)
		writeScopedFile(t, dir, "id_enc", encPEM)
		writeScopedFile(t, dir, "id_plain", plainPEM)

		ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"secret-pass"}}
		d := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, DialContext: srv.dialFunc()})
		layer := option.UnsetOptionLayer().WithBatchMode(true)
		authBoth := mustPrivateKeysAuth(t, []string{dir.String() + "/id_enc", dir.String() + "/id_plain"}, nil, algebraic.None[inventory.KeyPassphraseBinding]())
		assertDialSucceeds(t, ctx, d, ep, authBoth, layer)
		if ui.secretPromptCount() != 0 {
			t.Fatalf("BatchMode=yes 不得触发交互弹窗，实际 %d 次", ui.secretPromptCount())
		}
		hopOnly, digOnly := mustSingleHopPlan(t, ep, mustPrivateKeyAuth(t, dir.String()+"/id_enc", "", algebraic.None[inventory.KeyPassphraseBinding]()), layer)
		if _, dErr := d.DialHop(ctx, hopOnly, digOnly, nil); !errors.Is(dErr, ports.ErrSignerUnavailable) {
			t.Fatalf("仅含 BatchMode 未绑定加密私钥须返回 ErrSignerUnavailable，实际 %v", dErr)
		}
	})
}

func TestDialer_B2_RejectedZeroPrompt_AndAcceptedRSAPauseDeadline(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("RejectedEncryptedKey_ZeroPrompts", func(t *testing.T) {
		_, _, encRejected, _ := generateTestEd25519Key(t, "pass-rejected")
		acceptedKey, plainAccepted, _, _ := generateTestEd25519Key(t, "")
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{acceptedKey.PublicKey()}

		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b2-rej.example.test", 22)
		mustRecordHostKey(t, db, "b2-rej.example.test", 22, srvPub)
		writeScopedFile(t, dir, "id_rejected", encRejected)
		writeScopedFile(t, dir, "id_accepted", plainAccepted)

		ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"pass-rejected"}}
		d := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, DialContext: srv.dialFunc()})
		auth := mustPrivateKeysAuth(t, []string{dir.String() + "/id_rejected", dir.String() + "/id_accepted"}, nil, algebraic.None[inventory.KeyPassphraseBinding]())
		assertDialSucceeds(t, ctx, d, ep, auth, option.UnsetOptionLayer())
		if ui.secretPromptCount() != 0 {
			t.Fatalf("被服务端拒绝公钥的加密私钥不得触发口令提示，实际 %d 次", ui.secretPromptCount())
		}
	})

	t.Run("AcceptedRSA_PKOK_RSASHA256_PauseDeadline_AndCancel", func(t *testing.T) {
		rsaSigner, encRSA, _ := generateTestRSA2048Key(t, "rsa-pass-ok")
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{rsaSigner.PublicKey()}
		srv.pubKeyAlgos = []string{ssh.KeyAlgoRSASHA256}

		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b2-rsa.example.test", 22)
		mustRecordHostKey(t, db, "b2-rsa.example.test", 22, srvPub)
		writeScopedFile(t, dir, "id_rsa_enc", encRSA)

		clk := sim.NewSimClock(time.Unix(1700000000, 0))
		ui := &scriptInteractionStub{
			canInteract: true,
			onPromptSecret: func(_ context.Context, req ports.SecretPromptRequest, _ int) (string, error) {
				if !req.AllowAskpass() {
					return "", errors.New("expected AllowAskpass=true")
				}
				clk.Advance(30 * time.Second)
				return "rsa-pass-ok", nil
			},
		}
		d := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, Clock: clk, DialContext: srv.dialFunc()})
		layer := option.UnsetOptionLayer().WithConnectTimeout(algebraic.FromStdDuration(5 * time.Second))
		assertDialSucceeds(t, ctx, d, ep, mustPrivateKeyAuth(t, dir.String()+"/id_rsa_enc", "", algebraic.None[inventory.KeyPassphraseBinding]()), layer)
		if ui.secretPromptCount() != 1 || !ui.allSecretReqsAllowAskpass() {
			t.Fatalf("PK_OK 须恰好触发 1 次 AllowAskpass=true 口令提示，实际 %d 次", ui.secretPromptCount())
		}

		entered := make(chan struct{})
		cancelCtx, cancel := context.WithCancel(ctx)
		uiBlock := &scriptInteractionStub{
			canInteract: true,
			onPromptSecret: func(pCtx context.Context, _ ports.SecretPromptRequest, _ int) (string, error) {
				close(entered)
				<-pCtx.Done()
				return "", pCtx.Err()
			},
		}
		dCancel := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiBlock, Clock: clk, DialContext: srv.dialFunc()})
		hop, dig := mustSingleHopPlan(t, ep, mustPrivateKeyAuth(t, dir.String()+"/id_rsa_enc", "", algebraic.None[inventory.KeyPassphraseBinding]()), layer)
		var dialErr error
		_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			_ = n.Go(func(context.Context) error { <-entered; cancel(); return nil })
			_, dialErr = dCancel.DialHop(cancelCtx, hop, dig, nil)
			return nil
		})
		if !errors.Is(dialErr, context.Canceled) {
			t.Fatalf("暂停期父 ctx 取消必须立即返回 context.Canceled，实际 %v", dialErr)
		}
	})
}

func TestDialer_B2_INVF1_TOCTOU_AndWrongPassphraseFallthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("INVF1_VaultBinding_NeverFallsBackToPrompt", func(t *testing.T) {
		key, _, encPEM, keyPub := generateTestEd25519Key(t, "real-pass")
		vault := sim.NewSimVault(sim.NewSeededRand(42))
		wrongRef := tck.MustRef(t, "sim", "wrong-kp")
		putSimSecret(t, ctx, vault, wrongRef, "wrong-vault-pass")

		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}
		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b2-invf1.example.test", 22)
		mustRecordHostKey(t, db, "b2-invf1.example.test", 22, srvPub)
		writeScopedFile(t, dir, "id_vault", encPEM)

		ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"real-pass"}}
		d := mustNewDialer(t, dial.Config{HostTrust: db, Vault: vault, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, DialContext: srv.dialFunc()})
		bind, err := inventory.NewKeyPassphraseBinding(wrongRef, keyPub.Fingerprint())
		if err != nil {
			t.Fatalf("NewKeyPassphraseBinding: %v", err)
		}
		hop, dig := mustSingleHopPlan(t, ep, mustPrivateKeyAuth(t, dir.String()+"/id_vault", "", algebraic.Some(bind)), option.UnsetOptionLayer())
		if _, dErr := d.DialHop(ctx, hop, dig, nil); !errors.Is(dErr, ports.ErrAuthFailed) {
			t.Fatalf("INV-F1 Vault 错口令须严格失败关闭，实际 %v", dErr)
		}
		if ui.secretPromptCount() != 0 {
			t.Fatalf("INV-F1 铁律遭破坏：已绑定 Vault 的私钥绝不可回退交互提示，实际 %d 次", ui.secretPromptCount())
		}
	})

	t.Run("TOCTOU_FingerprintMismatch_FailsClosedNoFallback", func(t *testing.T) {
		key1, _, enc1, _ := generateTestEd25519Key(t, "shared-pass")
		_, _, enc2, _ := generateTestEd25519Key(t, "shared-pass")
		vault := sim.NewSimVault(sim.NewSeededRand(7))
		passRef := tck.MustRef(t, "sim", "fallback-pass")
		putSimSecret(t, ctx, vault, passRef, "pw-should-not-run")

		db, dir := newRealKnownHostsDB(t)
		ep := tck.MustEndpoint(t, "b2-toctou.example.test", 22)
		writeScopedFile(t, dir, "id_toctou", enc1)

		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{key1.PublicKey()}
		srv.password = "pw-should-not-run"
		srv.onPublicKey = func(ssh.PublicKey) { writeScopedFile(t, dir, "id_toctou", enc2) }
		mustRecordHostKey(t, db, "b2-toctou.example.test", 22, srvPub)

		ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{"shared-pass"}}
		d := mustNewDialer(t, dial.Config{HostTrust: db, Vault: vault, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, DialContext: srv.dialFunc()})
		auth := mustAuthComposite(t, mustPrivateKeyAuth(t, dir.String()+"/id_toctou", "", algebraic.None[inventory.KeyPassphraseBinding]()), mustPasswordAuth(t, passRef))
		hop, dig := mustSingleHopPlan(t, ep, auth, option.UnsetOptionLayer())
		_, dErr := d.DialHop(ctx, hop, dig, nil)
		if !errors.Is(dErr, ports.ErrAuthFailed) || !strings.Contains(dErr.Error(), domi18n.CanonicalFallback(domi18n.KeyKeySignerTOCTOUMismatch)) {
			t.Fatalf("TOCTOU 指纹变更必须立即中止握手且不得回退密码，实际 %v", dErr)
		}
	})
}

func TestDialer_B2_WrongPassphrase3x_AndCancel_Fallthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	key, _, encPEM, _ := generateTestEd25519Key(t, "correct-pass")
	vault := sim.NewSimVault(sim.NewSeededRand(9))
	passRef := tck.MustRef(t, "sim", "pw-ok")
	putSimSecret(t, ctx, vault, passRef, "login-ok")

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}
	srv.password = "login-ok"
	srv.kiQuestions = []string{"OTP:"}
	srv.kiEchos = []bool{false}
	srv.kiExpected = []string{"654321"}

	db, dir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "b2-fall.example.test", 22)
	mustRecordHostKey(t, db, "b2-fall.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_enc", encPEM)

	uiWrong := &scriptInteractionStub{canInteract: true, secretReplies: []string{"w1", "w2", "w3"}}
	dWrong := mustNewDialer(t, dial.Config{HostTrust: db, Vault: vault, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiWrong, DialContext: srv.dialFunc()})
	authPass := mustAuthComposite(t, mustPrivateKeyAuth(t, dir.String()+"/id_enc", "", algebraic.None[inventory.KeyPassphraseBinding]()), mustPasswordAuth(t, passRef))
	assertDialSucceeds(t, ctx, dWrong, ep, authPass, option.UnsetOptionLayer())
	if uiWrong.secretPromptCount() != 3 {
		t.Fatalf("3 次错口令应恰好提示 3 次后回退，实际 %d 次", uiWrong.secretPromptCount())
	}

	uiCancel := &scriptInteractionStub{
		canInteract: true,
		onPromptSecret: func(_ context.Context, _ ports.SecretPromptRequest, attempt int) (string, error) {
			if attempt == 1 {
				return "", ports.ErrInteractionCanceled
			}
			return "654321", nil
		},
	}
	dCancel := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiCancel, DialContext: srv.dialFunc()})
	authKI := mustAuthComposite(t, mustPrivateKeyAuth(t, dir.String()+"/id_enc", "", algebraic.None[inventory.KeyPassphraseBinding]()), mustInteractiveKIAuth(t))
	assertDialSucceeds(t, ctx, dCancel, ep, authKI, option.UnsetOptionLayer())
	if uiCancel.secretPromptCount() != 2 {
		t.Fatalf("口令取消（1 次）+ KI 应答（1 次）总计应为 2 次提示，实际 %d 次", uiCancel.secretPromptCount())
	}
}

func TestDialer_B2_LegacyEncryptedPEM_PostHostKeyOnly_AndFallthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rsaSigner, _, legacyPEM := generateTestRSA2048Key(t, "legacy-pass")
	vault := sim.NewSimVault(sim.NewSeededRand(13))
	passRef := tck.MustRef(t, "sim", "legacy-pw")
	putSimSecret(t, ctx, vault, passRef, "pw-fallback")

	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{rsaSigner.PublicKey()}
	srv.password = "pw-fallback"

	db, dir := newRealKnownHostsDB(t)
	epUntrusted := tck.MustEndpoint(t, "b2-legacy-untrusted.example.test", 22)
	epTrusted := tck.MustEndpoint(t, "b2-legacy-trusted.example.test", 22)
	mustRecordHostKey(t, db, "b2-legacy-trusted.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_legacy", legacyPEM)

	// 1. 未知主机密钥在老式加密 PEM 解密前即拒绝（0 次弹窗）。
	uiUntrusted := &scriptInteractionStub{canInteract: true, secretReplies: []string{"legacy-pass"}}
	dU := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiUntrusted, DialContext: srv.dialFunc()})
	hopU, digU := mustSingleHopPlan(t, epUntrusted, mustPrivateKeyAuth(t, dir.String()+"/id_legacy", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())
	if _, dErr := dU.DialHop(ctx, hopU, digU, nil); !errors.Is(dErr, ports.ErrHostKeyUnknown) || uiUntrusted.secretPromptCount() != 0 {
		t.Fatalf("未知主机密钥须零弹窗拒绝: err=%v prompts=%d", dErr, uiUntrusted.secretPromptCount())
	}

	// 2. 主机密钥校验通过后弹窗 1 次（AllowAskpass=true）完成认证。
	uiOK := &scriptInteractionStub{canInteract: true, secretReplies: []string{"legacy-pass"}}
	dOK := mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiOK, DialContext: srv.dialFunc()})
	assertDialSucceeds(t, ctx, dOK, epTrusted, mustPrivateKeyAuth(t, dir.String()+"/id_legacy", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())
	if uiOK.secretPromptCount() != 1 || !uiOK.allSecretReqsAllowAskpass() {
		t.Fatalf("老式 PEM 应恰好提示 1 次 AllowAskpass=true，实际 %d 次", uiOK.secretPromptCount())
	}

	// 3. 3 次错口令后平滑回退密码认证。
	uiFall := &scriptInteractionStub{canInteract: true, secretReplies: []string{"bad1", "bad2", "bad3"}}
	dFall := mustNewDialer(t, dial.Config{HostTrust: db, Vault: vault, ReadFS: osfs.NewOperatorReadFS(), Interaction: uiFall, DialContext: srv.dialFunc()})
	authFall := mustAuthComposite(t, mustPrivateKeyAuth(t, dir.String()+"/id_legacy", "", algebraic.None[inventory.KeyPassphraseBinding]()), mustPasswordAuth(t, passRef))
	assertDialSucceeds(t, ctx, dFall, epTrusted, authFall, option.UnsetOptionLayer())
	if uiFall.secretPromptCount() != 3 {
		t.Fatalf("老式 PEM 错口令应重试 3 次后回退，实际 %d 次", uiFall.secretPromptCount())
	}
}

func TestDialer_B3_HeadlessAskpass_AllFourPrompts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	encKey, _, encPEM, _ := generateTestEd25519Key(t, "ask-key-pass")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.password = "ask-login-pass"
	srv.authorizedPubs = []ssh.PublicKey{encKey.PublicKey()}
	srv.kiQuestions = []string{"Token:"}
	srv.kiEchos = []bool{false}
	srv.kiExpected = []string{"ask-ki-secret"}

	db, dir := newRealKnownHostsDB(t)
	writeScopedFile(t, dir, "id_ask", encPEM)
	epTrusted := tck.MustEndpoint(t, "b3-trusted.example.test", 22)
	epAskHost := tck.MustEndpoint(t, "b3-askhost.example.test", 22)
	mustRecordHostKey(t, db, "b3-trusted.example.test", 22, srvPub)

	newHeadless := func(ui *scriptInteractionStub, s *loopbackSSHSpec) *dial.Dialer {
		return mustNewDialer(t, dial.Config{HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui, DialContext: s.dialFunc()})
	}

	// 1. SSH 登录密码提示 + 2. StrictHostKeyChecking=ask 主机确认（AllowAskpass=true）。
	uiPassHost := &scriptInteractionStub{canInteract: false, canAskpass: true, confirmOK: true, secretReplies: []string{"ask-login-pass"}}
	layerAsk := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingAsk)
	assertDialSucceeds(t, ctx, newHeadless(uiPassHost, srv), epAskHost, inventory.NewAuthPasswordPrompt(), layerAsk)
	if !uiPassHost.allSecretReqsAllowAskpass() || len(uiPassHost.confirmReqs) != 1 || !uiPassHost.confirmReqs[0].AllowAskpass() {
		t.Fatalf("无 TTY Askpass 路径必须对密码与主机密钥确认均设置 AllowAskpass=true")
	}

	// 3. 惰性加密私钥口令提示（AllowAskpass=true）。
	uiKey := &scriptInteractionStub{canInteract: false, canAskpass: true, secretReplies: []string{"ask-key-pass"}}
	assertDialSucceeds(t, ctx, newHeadless(uiKey, srv), epTrusted, mustPrivateKeyAuth(t, dir.String()+"/id_ask", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())
	if !uiKey.allSecretReqsAllowAskpass() {
		t.Fatalf("惰性加密私钥口令必须设置 AllowAskpass=true")
	}

	// 4. Keyboard-Interactive 秘密质询（echo=false, AllowAskpass=true）成功；明文回显（echo=true）无 TTY 失败关闭。
	uiKI := &scriptInteractionStub{canInteract: false, canAskpass: true, secretReplies: []string{"ask-ki-secret"}}
	kiAuth := mustInteractiveKIAuth(t)
	assertDialSucceeds(t, ctx, newHeadless(uiKI, srv), epTrusted, kiAuth, option.UnsetOptionLayer())
	if !uiKI.allSecretReqsAllowAskpass() {
		t.Fatalf("KI 秘密质询必须设置 AllowAskpass=true")
	}

	srvEcho, srvEchoPub := newLoopbackSSHSpec(t)
	srvEcho.kiQuestions = []string{"Username:"}
	srvEcho.kiEchos = []bool{true}
	srvEcho.kiExpected = []string{"alice"}
	epEcho := tck.MustEndpoint(t, "b3-echo.example.test", 22)
	mustRecordHostKey(t, db, "b3-echo.example.test", 22, srvEchoPub)
	uiEcho := &scriptInteractionStub{canInteract: false, canAskpass: true, textReply: "alice"}
	hopEcho, digEcho := mustSingleHopPlan(t, epEcho, kiAuth, option.UnsetOptionLayer())
	if _, dErr := newHeadless(uiEcho, srvEcho).DialHop(ctx, hopEcho, digEcho, nil); !errors.Is(dErr, ports.ErrAuthFailed) {
		t.Fatalf("无 TTY 仅 Askpass 时 echo=true 明文 KI 质询必须失败关闭，实际 %v", dErr)
	}
}
