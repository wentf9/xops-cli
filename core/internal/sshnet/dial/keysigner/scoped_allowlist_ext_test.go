package keysigner_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type spyScopedFS struct {
	inner ports.ScopedRootFS
	calls atomic.Int32
}

func (s *spyScopedFS) EnsureRoot(dir pathalg.LocalDir, perm os.FileMode) error {
	s.calls.Add(1)
	return s.inner.EnsureRoot(dir, perm)
}

//xops:syncclosure
//xops:borrowed
func (s *spyScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	s.calls.Add(1)
	return s.inner.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

type realSignerAgent struct {
	pub    ports.PublicKeyInfo
	signer ssh.Signer
}

func (*realSignerAgent) DialAgent(context.Context, algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (a *realSignerAgent) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	return []ports.PublicKeyInfo{a.pub}, nil
}

func (a *realSignerAgent) SignWithAgent(_ context.Context, _ algebraic.Option[inventory.AgentSpec], key inventory.KeyFingerprint, _ string, data []byte) (ports.Signature, error) {
	var zero ports.Signature
	if !key.Equal(a.pub.Fingerprint()) {
		return zero, ports.ErrSignerUnavailable
	}
	sig, err := a.signer.Sign(rand.Reader, data)
	if err != nil {
		return zero, err
	}
	return ports.NewSignature(sig.Format, sig.Blob)
}

func makeSignedUserCert(t *testing.T, userPub ssh.PublicKey) (*ssh.Certificate, []byte) {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(CA): %v", err)
	}
	cert := &ssh.Certificate{
		Key:             userPub,
		CertType:        ssh.UserCert,
		KeyId:           "scoped-mcp-cert",
		ValidPrincipals: []string{"deploy"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return cert, ssh.MarshalAuthorizedKey(cert)
}

func writeScopedFile(t *testing.T, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, name string, perm os.FileMode, data []byte) pathalg.LocalRootedDest {
	t.Helper()
	dest, err := pathalg.ParseLocalRootedDest(name)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%s): %v", name, err)
	}
	if err := fsPort.WithRoot(dir, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, perm, func(w io.Writer) error {
			_, wErr := w.Write(data)
			return wErr
		})
	}); err != nil {
		t.Fatalf("AtomicReplace(%s): %v", name, err)
	}
	return dest
}

func mustKeySpec(t *testing.T, raw string) inventory.KeyPathSpec {
	t.Helper()
	kp, err := inventory.ParseKeyPathSpec(raw)
	if err != nil {
		t.Fatalf("ParseKeyPathSpec(%q): %v", raw, err)
	}
	return kp
}

func mustCertSpec(t *testing.T, raw string) inventory.CertPathSpec {
	t.Helper()
	cp, err := inventory.ParseCertPathSpec(raw)
	if err != nil {
		t.Fatalf("ParseCertPathSpec(%q): %v", raw, err)
	}
	return cp
}

func TestScopedKeyAllowlist_PlainVaultCertAgentAndAdversarial(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("validation_fail_closed", testScopedAllowlistValidation)
	t.Run("plain_vault_cert_and_relative_anchor", testScopedAllowlistPlainVaultCert)
	t.Run("unbound_encrypted_key_agent_match_with_cert", testScopedAllowlistAgentMatchWithCert)
	t.Run("insecure_perm_and_symlink_rejected", testScopedAllowlistInsecurePermAndSymlink)
	t.Run("windows_drive_strict_ascii_case_fold", testScopedAllowlistWindowsStrictASCIIFold)
}

func testScopedAllowlistWindowsStrictASCIIFold(t *testing.T) {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	simFS := sim.NewSimScopedRootFS(clk)
	spyFS := &spyScopedFS{inner: simFS}

	winDir, err := pathalg.ParseLocalDir(`C:\Users\k`)
	if err != nil {
		t.Fatalf("ParseLocalDir(winDir): %v", err)
	}
	if err := simFS.EnsureRoot(winDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	plainSigner, plainPEM, _, plainPub := makeEd25519Fixture(t, "")
	keyDest := writeScopedFile(t, simFS, winDir, "id_plain", 0o600, plainPEM)

	allowlist, err := keysigner.NewScopedKeyAllowlist(algebraic.None[pathalg.LocalDir](), []keysigner.ScopedKeyFileSpec{
		{RootDir: winDir, FileName: keyDest, Kind: keysigner.ScopedKeyFilePrivateKey},
	})
	if err != nil {
		t.Fatalf("NewScopedKeyAllowlist: %v", err)
	}
	ks, err := keysigner.NewKeySigner(keysigner.Config{
		ScopedFS: spyFS, AllowedKeyFiles: allowlist, Entropy: tck.NewDeterministicEntropy(23),
	})
	if err != nil {
		t.Fatalf("NewKeySigner: %v", err)
	}

	// Kelvin sign U+212A must NOT match allowlisted ASCII 'k' path on Windows drives.
	spyFS.calls.Store(0)
	kelvinAuth, _ := inventory.NewAuthPrivateKey(
		algebraic.NewNonEmpty(mustKeySpec(t, "C:/Users/\u212A/id_plain")),
		algebraic.None[inventory.KeyPassphraseBinding](),
		nil,
	)
	if _, err := ks.ListPublicKeys(ctx, kelvinAuth); !errors.Is(err, ports.ErrAuthFailed) || !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("Kelvin U+212A 路径不得命中白名单 C:/Users/k/id_plain，实际=%v", err)
	}
	if spyFS.calls.Load() != 0 {
		t.Fatalf("Kelvin U+212A 路径不得触发任何 ScopedFS 调用，实际=%d", spyFS.calls.Load())
	}

	// Legitimate ASCII case variation must still match allowlist.
	assertScopedKeySignOK(t, ctx, ks, "c:/users/K/ID_PLAIN", plainPub.Fingerprint(), ssh.KeyAlgoED25519, plainSigner.PublicKey())
}

func testScopedAllowlistValidation(t *testing.T) {
	al, err := keysigner.NewScopedKeyAllowlist(algebraic.None[pathalg.LocalDir](), nil)
	if err != nil || !al.IsValid() || al.Len() != 0 {
		t.Fatalf("空规格白名单期望有效且 Len==0: al=%+v err=%v", al, err)
	}
	if _, err := keysigner.NewKeySigner(keysigner.Config{AllowedKeyFiles: al}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("AllowedKeyFiles 有效但 ScopedFS==nil 须返回 ErrInvalidArgument，实际=%v", err)
	}
	relDir, _ := pathalg.ParseLocalDir("rel/dir")
	if _, err := keysigner.NewScopedKeyAllowlist(algebraic.Some(relDir), nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("相对 baseDir 须失败关闭，实际=%v", err)
	}
}

type scopedKeyTestFixture struct {
	sshDir      pathalg.LocalDir
	spyFS       *spyScopedFS
	ks          *keysigner.KeySigner
	plainSigner ssh.Signer
	plainPub    ports.PublicKeyInfo
	encPub      ports.PublicKeyInfo
	passRef     secret.Ref
	certObj     *ssh.Certificate
	certFP      inventory.KeyFingerprint
}

func buildScopedKeyTestFixture(t *testing.T, ctx context.Context) scopedKeyTestFixture {
	t.Helper()
	baseRaw := t.TempDir()
	sshRaw := filepath.Join(baseRaw, "ssh")
	if err := os.MkdirAll(sshRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	baseDir, _ := pathalg.ParseLocalDir(baseRaw)
	sshDir, _ := pathalg.ParseLocalDir(sshRaw)
	realFS := osfs.NewScopedRootFS()
	spyFS := &spyScopedFS{inner: realFS}

	plainSigner, plainPEM, _, plainPub := makeEd25519Fixture(t, "")
	const encPass = "ScopedMCP!Vault#2026"
	_, _, encPEM, encPub := makeEd25519Fixture(t, encPass)
	certSigner, certKeyPEM, _, _ := makeEd25519Fixture(t, "")
	certObj, certBytes := makeSignedUserCert(t, certSigner.PublicKey())

	plainDest := writeScopedFile(t, realFS, sshDir, "id_plain", 0o600, plainPEM)
	encDest := writeScopedFile(t, realFS, sshDir, "id_enc", 0o600, encPEM)
	certKeyDest := writeScopedFile(t, realFS, sshDir, "id_cert", 0o600, certKeyPEM)
	certSidecarDest := writeScopedFile(t, realFS, sshDir, "id_cert-cert.pub", 0o644, certBytes)
	relDest := writeScopedFile(t, realFS, sshDir, "id_rel", 0o600, plainPEM)
	_ = writeScopedFile(t, realFS, sshDir, "id_unlisted", 0o600, plainPEM)

	allowlist, err := keysigner.NewScopedKeyAllowlist(algebraic.Some(baseDir), []keysigner.ScopedKeyFileSpec{
		{RootDir: sshDir, FileName: plainDest, Kind: keysigner.ScopedKeyFilePrivateKey},
		{RootDir: sshDir, FileName: encDest, Kind: keysigner.ScopedKeyFilePrivateKey},
		{RootDir: sshDir, FileName: certKeyDest, Kind: keysigner.ScopedKeyFilePrivateKey},
		{RootDir: sshDir, FileName: certSidecarDest, Kind: keysigner.ScopedKeyFilePublicOrCert},
		{RootDir: sshDir, FileName: relDest, Kind: keysigner.ScopedKeyFilePrivateKey},
	})
	if err != nil {
		t.Fatalf("NewScopedKeyAllowlist: %v", err)
	}
	sv := sim.NewSimVault(sim.NewSeededRand(17))
	passRef, _ := secret.NewRef("offline", "enc_pass")
	if err := secret.WithBytes([]byte(encPass), func(box *secret.SecretBox) error {
		return sv.PutAndVerify(ctx, passRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	ks, err := keysigner.NewKeySigner(keysigner.Config{
		ScopedFS: spyFS, AllowedKeyFiles: allowlist, Vault: sv, Entropy: tck.NewDeterministicEntropy(11),
	})
	if err != nil {
		t.Fatalf("NewKeySigner: %v", err)
	}
	return scopedKeyTestFixture{
		sshDir: sshDir, spyFS: spyFS, ks: ks, plainSigner: plainSigner, plainPub: plainPub,
		encPub: encPub, passRef: passRef, certObj: certObj, certFP: keysigner.FingerprintOfSSHKey(certObj),
	}
}

func testScopedAllowlistPlainVaultCert(t *testing.T) {
	ctx := context.Background()
	fx := buildScopedKeyTestFixture(t, ctx)

	fx.spyFS.calls.Store(0)
	unlistedAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(mustKeySpec(t, fx.sshDir.String()+"/id_unlisted")), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if _, err := fx.ks.ListPublicKeys(ctx, unlistedAuth); !errors.Is(err, ports.ErrAuthFailed) || !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("未入白名单私钥须返回 ErrAuthFailed+ErrPermissionDenied，实际=%v", err)
	}
	if fx.spyFS.calls.Load() != 0 {
		t.Fatalf("未入白名单路径不得触发任何 ScopedFS 调用，实际=%d", fx.spyFS.calls.Load())
	}

	assertScopedKeySignOK(t, ctx, fx.ks, fx.sshDir.String()+"/id_plain", fx.plainPub.Fingerprint(), ssh.KeyAlgoED25519, fx.plainSigner.PublicKey())
	assertScopedKeySignOK(t, ctx, fx.ks, "ssh/id_rel", fx.plainPub.Fingerprint(), ssh.KeyAlgoED25519, fx.plainSigner.PublicKey())

	pb, _ := inventory.NewKeyPassphraseBinding(fx.passRef, fx.encPub.Fingerprint())
	encAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(mustKeySpec(t, fx.sshDir.String()+"/id_enc")), algebraic.Some(pb), nil)
	if encPubs, err := fx.ks.ListPublicKeys(ctx, encAuth); err != nil || len(encPubs) != 1 || !encPubs[0].Fingerprint().Equal(fx.encPub.Fingerprint()) {
		t.Fatalf("Vault 加密私钥加载失配: pubs=%+v err=%v", encPubs, err)
	}

	assertScopedKeySignOK(t, ctx, fx.ks, fx.sshDir.String()+"/id_cert", fx.certFP, ssh.CertAlgoED25519v01, fx.certObj)
}

func assertScopedKeySignOK(
	t *testing.T,
	ctx context.Context,
	ks *keysigner.KeySigner,
	keyPath string,
	wantFP inventory.KeyFingerprint,
	algo string,
	verifyPub ssh.PublicKey,
) {
	t.Helper()
	auth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(mustKeySpec(t, keyPath)), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	pubs, err := ks.ListPublicKeys(ctx, auth)
	if err != nil || len(pubs) != 1 || !pubs[0].Fingerprint().Equal(wantFP) {
		t.Fatalf("ListPublicKeys(%s) 失配: pubs=%+v err=%v", keyPath, pubs, err)
	}
	sig, err := ks.Sign(ctx, wantFP, algo, []byte("challenge-"+keyPath))
	if err != nil {
		t.Fatalf("Sign(%s): %v", keyPath, err)
	}
	if err := verifyPub.Verify([]byte("challenge-"+keyPath), &ssh.Signature{Format: sig.Format(), Blob: sig.Blob()}); err != nil {
		t.Fatalf("Verify(%s): %v", keyPath, err)
	}
}

func testScopedAllowlistAgentMatchWithCert(t *testing.T) {
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	simFS := sim.NewSimScopedRootFS(clk)
	sshDir, _ := pathalg.ParseLocalDir("/home/ops/.ssh")
	_ = simFS.EnsureRoot(sshDir, 0o700)

	encSigner, _, encPEM, encPub := makeEd25519Fixture(t, "AgentOnly!Pass#2026")
	certObj, certBytes := makeSignedUserCert(t, encSigner.PublicKey())
	certFP := keysigner.FingerprintOfSSHKey(certObj)

	encDest := writeScopedFile(t, simFS, sshDir, "id_agent_enc", 0o600, encPEM)
	certDest := writeScopedFile(t, simFS, sshDir, "id_agent_enc-cert.pub", 0o644, certBytes)
	allowlist, err := keysigner.NewScopedKeyAllowlist(algebraic.None[pathalg.LocalDir](), []keysigner.ScopedKeyFileSpec{
		{RootDir: sshDir, FileName: encDest, Kind: keysigner.ScopedKeyFilePrivateKey},
		{RootDir: sshDir, FileName: certDest, Kind: keysigner.ScopedKeyFilePublicOrCert},
	})
	if err != nil {
		t.Fatalf("NewScopedKeyAllowlist: %v", err)
	}
	ks, err := keysigner.NewKeySigner(keysigner.Config{
		ScopedFS: simFS, AllowedKeyFiles: allowlist, Agent: &realSignerAgent{pub: encPub, signer: encSigner},
	})
	if err != nil {
		t.Fatalf("NewKeySigner: %v", err)
	}
	auth, _ := inventory.NewAuthPrivateKey(
		algebraic.NewNonEmpty(mustKeySpec(t, "/home/ops/.ssh/id_agent_enc")),
		algebraic.None[inventory.KeyPassphraseBinding](),
		[]inventory.CertPathSpec{mustCertSpec(t, "/home/ops/.ssh/id_agent_enc-cert.pub")},
	)
	pubs, err := ks.ListPublicKeys(ctx, auth)
	if err != nil || len(pubs) < 1 || !pubs[0].Fingerprint().Equal(certFP) {
		t.Fatalf("未绑定加密私钥经 Agent 配对磁盘证书失配: pubs=%+v err=%v", pubs, err)
	}
	certSig, err := ks.Sign(ctx, certFP, ssh.CertAlgoED25519v01, []byte("agent-cert-msg"))
	if err != nil {
		t.Fatalf("Sign(agent+cert): %v", err)
	}
	if err := certObj.Verify([]byte("agent-cert-msg"), &ssh.Signature{Format: certSig.Format(), Blob: certSig.Blob()}); err != nil {
		t.Fatalf("Verify(agent+cert): %v", err)
	}
}

func testScopedAllowlistInsecurePermAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix 权限与符号链接专项校验")
	}
	ctx := context.Background()
	dirRaw := t.TempDir()
	dir, _ := pathalg.ParseLocalDir(dirRaw)
	_, plainPEM, _, _ := makeEd25519Fixture(t, "")

	widePath := filepath.Join(dirRaw, "id_wide")
	if err := os.WriteFile(widePath, plainPEM, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chmod(widePath, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	realTarget := filepath.Join(dirRaw, "id_real")
	if err := os.WriteFile(realTarget, plainPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(real): %v", err)
	}
	symPath := filepath.Join(dirRaw, "id_sym")
	if err := os.Symlink(realTarget, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	wideDest, _ := pathalg.ParseLocalRootedDest("id_wide")
	symDest, _ := pathalg.ParseLocalRootedDest("id_sym")
	allowlist, err := keysigner.NewScopedKeyAllowlist(algebraic.None[pathalg.LocalDir](), []keysigner.ScopedKeyFileSpec{
		{RootDir: dir, FileName: wideDest, Kind: keysigner.ScopedKeyFilePrivateKey},
		{RootDir: dir, FileName: symDest, Kind: keysigner.ScopedKeyFilePrivateKey},
	})
	if err != nil {
		t.Fatalf("NewScopedKeyAllowlist: %v", err)
	}
	ks, err := keysigner.NewKeySigner(keysigner.Config{
		ScopedFS: osfs.NewScopedRootFS(), AllowedKeyFiles: allowlist,
	})
	if err != nil {
		t.Fatalf("NewKeySigner: %v", err)
	}
	wideAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(mustKeySpec(t, widePath)), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if _, err := ks.ListPublicKeys(ctx, wideAuth); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("0644 宽权限私钥须被拒绝并返回 ErrPermissionDenied，实际=%v", err)
	}
	symAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(mustKeySpec(t, symPath)), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if _, err := ks.ListPublicKeys(ctx, symAuth); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接私钥须被拒绝并返回 ErrSymlinkRejected，实际=%v", err)
	}
}
