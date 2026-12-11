package dial_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type capturedVerifiedCall struct {
	meta          ports.VerifiedConnectionMeta
	hadBox        bool
	matchedSecret bool
}

type recordingVerifiedHook struct {
	mu         sync.Mutex
	wantSecret string
	returnErr  error
	calls      []capturedVerifiedCall
}

//xops:syncclosure
//xops:borrowed
func (h *recordingVerifiedHook) OnVerifiedConnection(
	_ context.Context,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	var matched bool
	if secretBox != nil && h.wantSecret != "" {
		_ = secret.WithBytes([]byte(h.wantSecret), func(exp *secret.SecretBox) error {
			matched = secretBox.Equal(exp)
			return nil
		})
	}
	h.mu.Lock()
	h.calls = append(h.calls, capturedVerifiedCall{
		meta:          meta,
		hadBox:        secretBox != nil && secretBox.IsValid(),
		matchedSecret: matched,
	})
	retErr := h.returnErr
	h.mu.Unlock()
	return retErr
}

func (h *recordingVerifiedHook) snapshot() []capturedVerifiedCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]capturedVerifiedCall(nil), h.calls...)
}

type sequencedInteractionPort struct {
	mu      sync.Mutex
	replies []string
	idx     int
}

func (*sequencedInteractionPort) CanInteract() bool { return true }
func (*sequencedInteractionPort) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*sequencedInteractionPort) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
//xops:borrowed
func (p *sequencedInteractionPort) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	p.mu.Lock()
	var reply string
	if p.idx < len(p.replies) {
		reply = p.replies[p.idx]
		p.idx++
	} else if len(p.replies) > 0 {
		reply = p.replies[len(p.replies)-1]
	}
	p.mu.Unlock()
	return secret.WithBytes([]byte(reply), func(box *secret.SecretBox) error { return fn(box) })
}

type brokenEntropyPort struct{}

func (brokenEntropyPort) Read([]byte) (int, error) { return 0, errors.New("broken entropy") }

func mustHopWithOrigin(t *testing.T, origin option.OriginKind, nodeID string, ep netaddr.Endpoint, auth inventory.AuthMethod) (plan.HopSpec, plan.HopDigest) {
	t.Helper()
	return mustHopWithOriginAndLayer(t, origin, nodeID, ep, auth, option.UnsetOptionLayer())
}

func mustHopWithOriginAndLayer(t *testing.T, origin option.OriginKind, nodeID string, ep netaddr.Endpoint, auth inventory.AuthMethod, cliLayer option.OptionLayer) (plan.HopSpec, plan.HopDigest) {
	t.Helper()
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(origin, ep, cliLayer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nodeID, user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	dig, ok := cp.HopDigestAt(0)
	if !ok {
		t.Fatal("missing hop digest")
	}
	return hop, dig
}

func TestVerifiedHook_FailedHandshakeNeverInvokesHook(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	srv, hostPub := newLoopbackSSHSpec(t)
	srv.password = "correct-password"

	ep, _ := netaddr.ParseEndpoint("198.51.100.201:22")
	if err := db.RecordHostKey(ctx, ep, hostPub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}
	hook := &recordingVerifiedHook{wantSecret: "wrong-password"}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Interaction:  &sequencedInteractionPort{replies: []string{"wrong-password"}},
		DialContext:  srv.dialFunc(),
		VerifiedHook: hook,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	hop, dig := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-fail", ep, inventory.NewAuthPasswordPrompt())
	if _, err := d.DialHop(ctx, hop, dig, nil); err == nil {
		t.Fatal("错误密码握手必须失败")
	}
	if calls := hook.snapshot(); len(calls) != 0 {
		t.Fatalf("握手失败绝不能调用 VerifiedConnectionHook，实际调用=%d", len(calls))
	}
}

func TestVerifiedHook_MultiAuthOnlyPassesWinningSecretAndNonFatalHookErr(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, keyDir := newRealKnownHostsDB(t)

	srvA, hostPubA := newLoopbackSSHSpec(t)
	cliSignerA, _, _, cliPubA := generateTestEd25519Key(t, "")
	srvA.password = "real-server-pw"
	srvA.authorizedPubs = []ssh.PublicKey{cliSignerA.PublicKey()}
	epA, _ := netaddr.ParseEndpoint("198.51.100.202:22")
	if err := db.RecordHostKey(ctx, epA, hostPubA, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey(A): %v", err)
	}
	hookA := &recordingVerifiedHook{wantSecret: "wrong-staged-pw"}
	compA, err := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](inventory.NewAuthPasswordPrompt(), mustAgentAuth(t)))
	if err != nil {
		t.Fatalf("NewAuthComposite(A): %v", err)
	}
	prefList, err := option.ParsePreferredAuthentications("password,publickey")
	if err != nil {
		t.Fatalf("ParsePreferredAuthentications: %v", err)
	}
	dA, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Agent:        &testSignerPort{signer: cliSignerA, pub: cliPubA},
		Interaction:  &sequencedInteractionPort{replies: []string{"wrong-staged-pw"}},
		DialContext:  srvA.dialFunc(),
		VerifiedHook: hookA,
	})
	if err != nil {
		t.Fatalf("NewDialer(A): %v", err)
	}
	hopA, digA := mustHopWithOriginAndLayer(t, option.OriginAdHoc, "adhoc-multi-a", epA, compA, option.UnsetOptionLayer().WithPreferredAuthentications(prefList))
	connA, err := dA.DialHop(ctx, hopA, digA, nil)
	if err != nil {
		t.Fatalf("DialHop(A): %v", err)
	}
	_ = connA.Close()
	callsA := hookA.snapshot()
	if len(callsA) != 1 || callsA[0].meta.AuthKind != ports.VerifiedAuthNone || callsA[0].hadBox || !callsA[0].meta.IsAdHoc {
		t.Fatalf("场景 A 失败密码后 Agent 获胜应回调 VerifiedAuthNone+nil，实际=%+v", callsA)
	}

	srvB, hostPubB := newLoopbackSSHSpec(t)
	srvB.password = "winning-login-pw"
	cliSignerB, _, encPEMB, _ := generateTestEd25519Key(t, "correct-key-pass")
	srvB.authorizedPubs = []ssh.PublicKey{cliSignerB.PublicKey()}
	writeScopedFile(t, keyDir, "id_fallback", encPEMB)
	keyPath := filepath.Join(keyDir.String(), "id_fallback")

	epB, _ := netaddr.ParseEndpoint("198.51.100.208:22")
	if err := db.RecordHostKey(ctx, epB, hostPubB, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey(B): %v", err)
	}
	hookB := &recordingVerifiedHook{
		wantSecret: "winning-login-pw",
		returnErr:  errors.New("simulated non-fatal vault save error"),
	}
	keyAuth := mustPrivateKeyAuth(t, keyPath, "", algebraic.None[inventory.KeyPassphraseBinding]())
	compB, err := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](keyAuth, inventory.NewAuthPasswordPrompt()))
	if err != nil {
		t.Fatalf("NewAuthComposite(B): %v", err)
	}
	dB, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		ReadFS:       osfs.NewOperatorReadFS(),
		Interaction:  &sequencedInteractionPort{replies: []string{"wrong-1", "wrong-2", "wrong-3", "winning-login-pw"}},
		DialContext:  srvB.dialFunc(),
		VerifiedHook: hookB,
	})
	if err != nil {
		t.Fatalf("NewDialer(B): %v", err)
	}
	hopB, digB := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-multi-b", epB, compB)
	connB, err := dB.DialHop(ctx, hopB, digB, nil)
	if err != nil {
		t.Fatalf("即使 VerifiedHook 返回非致命错误，DialHop 也绝不应断开成功连接: %v", err)
	}
	defer func() { _ = connB.Close() }()

	callsB := hookB.snapshot()
	if len(callsB) != 1 {
		t.Fatalf("期望回调 1 次，实际=%d", len(callsB))
	}
	c := callsB[0]
	if c.meta.AuthKind != ports.VerifiedAuthPassword || !c.hadBox || !c.matchedSecret || !c.meta.IsAdHoc || c.meta.HasSavedNode {
		t.Fatalf("多认证获胜步骤回调失配: %+v", c)
	}
}

func TestVerifiedHook_EncryptedKeyPassphraseWithRetryAndFingerprint(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, keyDir := newRealKnownHostsDB(t)
	srv, hostPub := newLoopbackSSHSpec(t)

	cliSigner, _, encPEM, cliPubInfo := generateTestEd25519Key(t, "real-key-passphrase")
	srv.authorizedPubs = []ssh.PublicKey{cliSigner.PublicKey()}
	writeScopedFile(t, keyDir, "id_enc", encPEM)
	keyPath := filepath.Join(keyDir.String(), "id_enc")

	ep, _ := netaddr.ParseEndpoint("198.51.100.203:22")
	if err := db.RecordHostKey(ctx, ep, hostPub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}
	hook := &recordingVerifiedHook{wantSecret: "real-key-passphrase"}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		ReadFS:       osfs.NewOperatorReadFS(),
		Interaction:  &sequencedInteractionPort{replies: []string{"bad-attempt-1", "real-key-passphrase"}},
		DialContext:  srv.dialFunc(),
		VerifiedHook: hook,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	keyAuth := mustPrivateKeyAuth(t, keyPath, "", algebraic.None[inventory.KeyPassphraseBinding]())
	hop, dig := mustHopWithOrigin(t, option.OriginManaged, "prod-key-node", ep, keyAuth)
	conn, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(encrypted key): %v", err)
	}
	defer func() { _ = conn.Close() }()

	calls := hook.snapshot()
	if len(calls) != 1 {
		t.Fatalf("期望回调 1 次，实际=%d", len(calls))
	}
	c := calls[0]
	if c.meta.AuthKind != ports.VerifiedAuthKeyPassphrase || !c.hadBox || !c.matchedSecret ||
		c.meta.KeyPath != keyPath || !c.meta.KeyFingerprint.Equal(cliPubInfo.Fingerprint()) ||
		c.meta.IsAdHoc || !c.meta.HasSavedNode {
		t.Fatalf("加密私钥口令回调元数据或密文失配: %+v wantFP=%s", c, cliPubInfo.Fingerprint())
	}
}

func TestVerifiedHook_KeyboardInteractiveStaticVsOTPAndMultiRound(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	rule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "unmatched", PromptPattern: "^NEVER_MATCH$"}, mustTestSecretRef(t, "unused"))
	kiAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))

	srvStatic, hostPub1 := newLoopbackSSHSpec(t)
	srvStatic.kiRounds = []kiRoundSpec{
		{instruction: "Banner only", questions: nil},
		{instruction: "PAM auth", questions: []string{"Password: "}, echos: []bool{false}, expected: []string{"static-ki-pw"}},
	}
	ep1, _ := netaddr.ParseEndpoint("198.51.100.204:22")
	_ = db.RecordHostKey(ctx, ep1, hostPub1, option.UnsetKnownHostsList())
	hook1 := &recordingVerifiedHook{wantSecret: "static-ki-pw"}
	d1, _ := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Interaction:  &sequencedInteractionPort{replies: []string{"static-ki-pw"}},
		DialContext:  srvStatic.dialFunc(),
		VerifiedHook: hook1,
	})
	hop1, dig1 := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-ki-static", ep1, kiAuth)
	conn1, err := d1.DialHop(ctx, hop1, dig1, nil)
	if err != nil {
		t.Fatalf("DialHop(static KI): %v", err)
	}
	_ = conn1.Close()
	c1 := hook1.snapshot()
	if len(c1) != 1 || c1[0].meta.AuthKind != ports.VerifiedAuthKeyboardInteractive || !c1[0].hadBox || !c1[0].matchedSecret {
		t.Fatalf("单轮静态 KI 密码回调失配: %+v", c1)
	}

	srvOTP, hostPub2 := newLoopbackSSHSpec(t)
	srvOTP.kiQuestions = []string{"Verification code: "}
	srvOTP.kiEchos = []bool{false}
	srvOTP.kiExpected = []string{"123456"}
	ep2, _ := netaddr.ParseEndpoint("198.51.100.205:22")
	_ = db.RecordHostKey(ctx, ep2, hostPub2, option.UnsetKnownHostsList())
	hook2 := &recordingVerifiedHook{wantSecret: "123456"}
	d2, _ := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Interaction:  &sequencedInteractionPort{replies: []string{"123456"}},
		DialContext:  srvOTP.dialFunc(),
		VerifiedHook: hook2,
	})
	hop2, dig2 := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-ki-otp", ep2, kiAuth)
	conn2, err := d2.DialHop(ctx, hop2, dig2, nil)
	if err != nil {
		t.Fatalf("DialHop(OTP KI): %v", err)
	}
	_ = conn2.Close()
	c2 := hook2.snapshot()
	if len(c2) != 1 || c2[0].meta.AuthKind != ports.VerifiedAuthNone || c2[0].hadBox {
		t.Fatalf("OTP KI 绝不能暂存凭据，实际=%+v", c2)
	}

	srvMulti, hostPub3 := newLoopbackSSHSpec(t)
	srvMulti.kiRounds = []kiRoundSpec{
		{questions: []string{"Password: "}, echos: []bool{false}, expected: []string{"first-round-pw"}},
		{questions: []string{"Verification code: "}, echos: []bool{false}, expected: []string{"654321"}},
	}
	ep3, _ := netaddr.ParseEndpoint("198.51.100.206:22")
	_ = db.RecordHostKey(ctx, ep3, hostPub3, option.UnsetKnownHostsList())
	hook3 := &recordingVerifiedHook{wantSecret: "first-round-pw"}
	d3, _ := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Interaction:  &sequencedInteractionPort{replies: []string{"first-round-pw", "654321"}},
		DialContext:  srvMulti.dialFunc(),
		VerifiedHook: hook3,
	})
	hop3, dig3 := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-ki-multi", ep3, kiAuth)
	conn3, err := d3.DialHop(ctx, hop3, dig3, nil)
	if err != nil {
		t.Fatalf("DialHop(multi-round KI): %v", err)
	}
	_ = conn3.Close()
	c3 := hook3.snapshot()
	if len(c3) != 1 || c3[0].meta.AuthKind != ports.VerifiedAuthNone || c3[0].hadBox {
		t.Fatalf("多轮 KI 绝不能暂存任何凭据，实际=%+v", c3)
	}
}

func TestVerifiedHook_AgentLoginAndBrokenEntropyFailSafe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	srv, hostPub := newLoopbackSSHSpec(t)
	cliSigner, _, _, cliPubInfo := generateTestEd25519Key(t, "")
	srv.authorizedPubs = []ssh.PublicKey{cliSigner.PublicKey()}
	srv.password = "pw-with-broken-entropy"

	ep, _ := netaddr.ParseEndpoint("198.51.100.207:22")
	if err := db.RecordHostKey(ctx, ep, hostPub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}

	hookAgent := &recordingVerifiedHook{}
	dAgent, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Agent:        &testSignerPort{signer: cliSigner, pub: cliPubInfo},
		DialContext:  srv.dialFunc(),
		VerifiedHook: hookAgent,
	})
	if err != nil {
		t.Fatalf("NewDialer(agent): %v", err)
	}
	hopAgent, digAgent := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-agent", ep, mustAgentAuth(t))
	connAgent, err := dAgent.DialHop(ctx, hopAgent, digAgent, nil)
	if err != nil {
		t.Fatalf("DialHop(agent): %v", err)
	}
	_ = connAgent.Close()
	ca := hookAgent.snapshot()
	if len(ca) != 1 || ca[0].meta.AuthKind != ports.VerifiedAuthNone || ca[0].hadBox || !ca[0].meta.IsAdHoc || ca[0].meta.HasSavedNode {
		t.Fatalf("Agent 登录回调失配: %+v", ca)
	}

	hookEntropy := &recordingVerifiedHook{wantSecret: "pw-with-broken-entropy"}
	dBroken, err := dial.NewDialer(dial.Config{
		HostTrust:    db,
		Entropy:      brokenEntropyPort{},
		Interaction:  &sequencedInteractionPort{replies: []string{"pw-with-broken-entropy"}},
		DialContext:  srv.dialFunc(),
		VerifiedHook: hookEntropy,
	})
	if err != nil {
		t.Fatalf("NewDialer(broken entropy): %v", err)
	}
	hopPW, digPW := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-entropy", ep, inventory.NewAuthPasswordPrompt())
	connPW, err := dBroken.DialHop(ctx, hopPW, digPW, nil)
	if err != nil {
		t.Fatalf("熵源故障不应阻断 SSH 拨号: %v", err)
	}
	_ = connPW.Close()
	ce := hookEntropy.snapshot()
	if len(ce) != 1 || ce[0].meta.AuthKind != ports.VerifiedAuthNone || ce[0].hadBox {
		t.Fatalf("熵源故障降级回调失配: %+v", ce)
	}
}

func mustTestSecretRef(t *testing.T, key string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef("default", key)
	if err != nil {
		t.Fatalf("NewRef(%s): %v", key, err)
	}
	return ref
}
