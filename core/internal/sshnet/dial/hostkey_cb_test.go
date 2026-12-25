package dial

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type rekeyCtxSpyTrust struct {
	calls       int
	ctxErrs     []error
	hadDeadline []bool
}

func (*rekeyCtxSpyTrust) PreferredAlgorithms(context.Context, netaddr.Endpoint, option.KnownHostsList) ([]string, error) {
	return nil, nil
}

func (s *rekeyCtxSpyTrust) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	_, hasDL := ctx.Deadline()
	s.calls++
	s.ctxErrs = append(s.ctxErrs, ctx.Err())
	s.hadDeadline = append(s.hadDeadline, hasDL)
	return ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
		Endpoint:  req.Endpoint(),
		Presented: req.Presented(),
		Status:    ports.HostTrustTrusted,
	})
}

func (*rekeyCtxSpyTrust) RecordHostKey(context.Context, netaddr.Endpoint, ports.PublicKeyInfo, option.KnownHostsList) error {
	return nil
}

func genTestSSHPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return sshPub
}

func TestHostKeyCallback_RekeyUsesFreshBoundedContextAndRejectsSwap(t *testing.T) {
	ep := tck.MustEndpoint(t, "rekey-cb.example.test", 22)
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "test-node", user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}

	spy := &rekeyCtxSpyTrust{}
	d, err := NewDialer(Config{HostTrust: spy})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	hsCtx, cancelHS := context.WithCancel(context.Background())
	cb, markDone, isVerified := d.buildHostKeyCallback(hsCtx, hop, nil)
	key1 := genTestSSHPub(t)
	key2 := genTestSSHPub(t)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

	if err := cb("rekey-cb.example.test:22", addr, key1); err != nil {
		t.Fatalf("initial hostKeyCallback: %v", err)
	}
	if !isVerified() {
		t.Fatal("initial hostKeyCallback must mark verified")
	}
	markDone()
	cancelHS()

	if err := cb("rekey-cb.example.test:22", addr, key1); err != nil {
		t.Fatalf("rekey hostKeyCallback with same key after hsCtx cancel failed: %v", err)
	}
	if spy.calls != 2 || spy.ctxErrs[1] != nil || !spy.hadDeadline[1] {
		t.Fatalf("rekey VerifyHostKey must use fresh bounded context: calls=%d errs=%v hadDL=%v", spy.calls, spy.ctxErrs, spy.hadDeadline)
	}
	if err := cb("rekey-cb.example.test:22", addr, key2); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("rekey hostKeyCallback with swapped key expected ErrHostKeyMismatch, got %v", err)
	}
}

type pinnedUnknownBugTrust struct {
	expectedFP inventory.KeyFingerprint
	observed   []ports.HostTrustStatus
}

func (*pinnedUnknownBugTrust) PreferredAlgorithms(context.Context, netaddr.Endpoint, option.KnownHostsList) ([]string, error) {
	return nil, nil
}

func (s *pinnedUnknownBugTrust) VerifyHostKey(_ context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	return ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
		Endpoint:             req.Endpoint(),
		Presented:            req.Presented(),
		Status:               ports.HostTrustUnknown,
		ExpectedFingerprints: []inventory.KeyFingerprint{s.expectedFP},
		Reason:               "buggy trust port returning unknown despite pinned key",
	})
}

func (s *pinnedUnknownBugTrust) ObserveHostTrustCheck(chk ports.HostTrustCheck) {
	s.observed = append(s.observed, chk.Status())
}

func (*pinnedUnknownBugTrust) RecordHostKey(context.Context, netaddr.Endpoint, ports.PublicKeyInfo, option.KnownHostsList) error {
	return nil
}

func TestHostKeyCallback_PinnedCertSubstitutionRecordsMismatchAndDefenseInDepth(t *testing.T) {
	ep := tck.MustEndpoint(t, "pinned-cert.example.test", 22)
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset.WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo), unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "pinned-node", user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}

	pinnedKey := genTestSSHPub(t)
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ca): %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(ca): %v", err)
	}
	hostCert := &ssh.Certificate{
		Key:             genTestSSHPub(t),
		CertType:        ssh.HostCert,
		KeyId:           "mitm-cert",
		ValidPrincipals: []string{"pinned-cert.example.test"},
		ValidAfter:      1,
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := hostCert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}

	// 1. Real KnownHostsDB with pinned regular key + MITM host cert -> ErrHostKeyMismatch & mismatch latched.
	baseDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	khDir, err := baseDir.JoinComponent("ssh")
	if err != nil {
		t.Fatalf("JoinComponent: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(khDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{RootFS: rootFS, DefaultDir: khDir})
	if err != nil {
		t.Fatalf("NewKnownHostsDB: %v", err)
	}
	pinnedPubInfo, err := keysigner.PublicKeyInfoFromSSH(pinnedKey)
	if err != nil {
		t.Fatalf("PublicKeyInfoFromSSH: %v", err)
	}
	if err := db.RecordHostKey(context.Background(), ep, pinnedPubInfo, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}
	dReal, err := NewDialer(Config{HostTrust: db})
	if err != nil {
		t.Fatalf("NewDialer(real): %v", err)
	}
	cbReal, _, isVerifiedReal := dReal.buildHostKeyCallback(context.Background(), hop, nil)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	if err := cbReal("pinned-cert.example.test:22", addr, hostCert); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("real KnownHostsDB pinned cert substitution expected ErrHostKeyMismatch, got %v", err)
	}
	if isVerifiedReal() {
		t.Fatal("real KnownHostsDB pinned cert substitution must never mark host key verified")
	}

	// 2. Defense-in-depth: even if a custom HostTrustPort returns Unknown with non-empty ExpectedFingerprints,
	// dial must upgrade it to Mismatch, latch mismatchSeen, notify observer, and return ErrHostKeyMismatch.
	fp, err := inventory.ParseKeyFingerprint(tck.TestFingerprintA)
	if err != nil {
		t.Fatalf("ParseKeyFingerprint: %v", err)
	}
	bugTrust := &pinnedUnknownBugTrust{expectedFP: fp}
	d, err := NewDialer(Config{HostTrust: bugTrust})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	cb, _, isVerified := d.buildHostKeyCallback(context.Background(), hop, nil)
	err = cb("pinned-cert.example.test:22", addr, hostCert)
	if !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("pinned cert substitution expected ErrHostKeyMismatch, got %v", err)
	}
	if isVerified() {
		t.Fatal("mismatch must never mark host key verified")
	}
	if len(bugTrust.observed) != 1 || bugTrust.observed[0] != ports.HostTrustMismatch {
		t.Fatalf("observer must receive upgraded HostTrustMismatch, got %v", bugTrust.observed)
	}
}
