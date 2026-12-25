package hostkey_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func genSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

func pubInfoFromSSHKey(t *testing.T, key ssh.PublicKey) ports.PublicKeyInfo {
	t.Helper()
	blob := key.Marshal()
	pk, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   key.Type(),
		Fingerprint: inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob)),
		WireBlob:    blob,
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo: %v", err)
	}
	return pk
}

func signTestCert(t *testing.T, ca ssh.Signer, hostPub ssh.PublicKey, certType uint32, principals []string, after, before uint64, critOpts map[string]string) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             hostPub,
		CertType:        certType,
		KeyId:           "host-cert-test",
		ValidPrincipals: principals,
		ValidAfter:      after,
		ValidBefore:     before,
		Permissions:     ssh.Permissions{CriticalOptions: critOpts},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return cert
}

// signEmptyPrincipalTestCert builds a cryptographically valid CA-signed host certificate
// with empty ValidPrincipals (which x/crypto/ssh's SignCert refuses to emit, but OpenSSH
// ssh-keygen or an external CA can produce).
func signEmptyPrincipalTestCert(t *testing.T, ca ssh.Signer, hostPub ssh.PublicKey, after, before uint64) *ssh.Certificate {
	t.Helper()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	cert := &ssh.Certificate{
		Nonce:        nonce,
		Key:          hostPub,
		CertType:     ssh.HostCert,
		KeyId:        "host-cert-empty-principals",
		ValidAfter:   after,
		ValidBefore:  before,
		SignatureKey: ca.PublicKey(),
	}
	unsignedWire := cert.Marshal()
	toSign := unsignedWire[:len(unsignedWire)-4]
	sig, err := ca.Sign(rand.Reader, toSign)
	if err != nil {
		t.Fatalf("ca.Sign(empty-principals cert): %v", err)
	}
	cert.Signature = sig
	if err := ca.PublicKey().Verify(toSign, cert.Signature); err != nil {
		t.Fatalf("empty-principals cert signature self-check failed: %v", err)
	}
	return cert
}

func verifyKey(t *testing.T, db *hostkey.KnownHostsDB, ep string, key ports.PublicKeyInfo) ports.HostTrustCheck {
	t.Helper()
	req, err := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint:  tck.MustEndpoint(t, ep, 22),
		Presented: key,
		Mode:      option.StrictHostKeyCheckingYes,
	})
	if err != nil {
		t.Fatalf("NewHostTrustRequest: %v", err)
	}
	chk, err := db.VerifyHostKey(context.Background(), req)
	if err != nil {
		t.Fatalf("VerifyHostKey: %v", err)
	}
	return chk
}

func TestKnownHostsDB_HostCertificatesAndRevokedTriCheck(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	clk := sim.NewSimClock(now)
	db, dir := newTestDB(t, func(cfg *hostkey.Config) { cfg.Clock = clk })

	ca := genSSHSigner(t)
	otherCA := genSSHSigner(t)
	hostKey := genSSHSigner(t)
	revokedHostKey := genSSHSigner(t)
	revokedCA := genSSHSigner(t)

	caLine := fmt.Sprintf("@cert-authority *.ca.example.test %s", string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	revCAAlsoCALine := fmt.Sprintf("@cert-authority revca.example.test %s", string(ssh.MarshalAuthorizedKey(revokedCA.PublicKey())))
	revHostLine := fmt.Sprintf("@revoked app.ca.example.test %s", string(ssh.MarshalAuthorizedKey(revokedHostKey.PublicKey())))
	revCALine := fmt.Sprintf("@revoked revca.example.test %s", string(ssh.MarshalAuthorizedKey(revokedCA.PublicKey())))
	writeRawKnownHosts(t, dir, "known_hosts", caLine+revCAAlsoCALine+revHostLine+revCALine)

	after := uint64(now.Add(-time.Hour).Unix())
	before := uint64(now.Add(time.Hour).Unix())

	validCert := signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, after, before, nil)
	if chk := verifyKey(t, db, "app.ca.example.test", pubInfoFromSSHKey(t, validCert)); !chk.IsTrusted() {
		t.Fatalf("合法 @cert-authority 主机证书应受信任，实际 %s (%s)", chk.Status(), chk.Reason())
	}
	multiPrincipalCert := signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"db.ca.example.test", "cache.ca.example.test"}, after, before, nil)
	if chk := verifyKey(t, db, "db.ca.example.test", pubInfoFromSSHKey(t, multiPrincipalCert)); !chk.IsTrusted() {
		t.Fatalf("多 principal @cert-authority 主机证书应受信任，实际 %s (%s)", chk.Status(), chk.Reason())
	}
	emptyPrincipalCert := signEmptyPrincipalTestCert(t, ca, hostKey.PublicKey(), after, before)
	assertCertNotTrusted(t, db, "db.ca.example.test", emptyPrincipalCert, ports.HostTrustMismatch)
	tamperedCert := *validCert
	tamperedCert.ValidPrincipals = []string{"db.ca.example.test"}
	assertCertNotTrusted(t, db, "db.ca.example.test", &tamperedCert, ports.HostTrustMismatch)
	algos, err := db.PreferredAlgorithms(context.Background(), tck.MustEndpoint(t, "app.ca.example.test", 22), option.UnsetKnownHostsList())
	if err != nil || !slices.Contains(algos, ssh.CertAlgoED25519v01) {
		t.Fatalf("PreferredAlgorithms 应包含主机证书算法，实际 %v err=%v", algos, err)
	}

	assertCertNotTrusted(
		t,
		db,
		"app.ca.example.test",
		signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, after, uint64(now.Add(-time.Minute).Unix()), nil),
		ports.HostTrustMismatch,
	)
	assertCertNotTrusted(
		t,
		db,
		"app.ca.example.test",
		signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, uint64(now.Add(time.Minute).Unix()), before, nil),
		ports.HostTrustMismatch,
	)
	assertCertNotTrusted(t, db, "app.ca.example.test", signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"wrong.ca.example.test"}, after, before, nil), ports.HostTrustMismatch)
	assertCertNotTrusted(t, db, "app.ca.example.test", signTestCert(t, ca, hostKey.PublicKey(), ssh.UserCert, []string{"app.ca.example.test"}, after, before, nil), ports.HostTrustMismatch)
	assertCertNotTrusted(
		t,
		db,
		"app.ca.example.test",
		signTestCert(t, ca, hostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, after, before, map[string]string{"unknown-opt": "1"}),
		ports.HostTrustMismatch,
	)
	assertCertNotTrusted(t, db, "app.ca.example.test", signTestCert(t, otherCA, hostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, after, before, nil), ports.HostTrustMismatch)
	assertCertNotTrusted(t, db, "noca.example.test", signTestCert(t, otherCA, hostKey.PublicKey(), ssh.HostCert, []string{"noca.example.test"}, after, before, nil), ports.HostTrustUnknown)

	revokedHostWrapped := signTestCert(t, otherCA, revokedHostKey.PublicKey(), ssh.HostCert, []string{"app.ca.example.test"}, after, before, nil)
	assertCertNotTrusted(t, db, "app.ca.example.test", revokedHostWrapped, ports.HostTrustRevoked)
	revokedCASigned := signTestCert(t, revokedCA, hostKey.PublicKey(), ssh.HostCert, []string{"revca.example.test"}, after, before, nil)
	assertCertNotTrusted(t, db, "revca.example.test", revokedCASigned, ports.HostTrustRevoked)

	if rErr := db.RecordHostKey(
		context.Background(),
		tck.MustEndpoint(t, "app.ca.example.test", 22),
		pubInfoFromSSHKey(t, validCert),
		option.UnsetKnownHostsList(),
	); !errors.Is(rErr, ports.ErrInvalidArgument) {
		t.Fatalf("RecordHostKey 必须拒绝原始 SSH 主机证书，实际 %v", rErr)
	}
}

func assertCertNotTrusted(t *testing.T, db *hostkey.KnownHostsDB, host string, cert *ssh.Certificate, want ports.HostTrustStatus) {
	t.Helper()
	chk := verifyKey(t, db, host, pubInfoFromSSHKey(t, cert))
	if chk.Status() != want {
		t.Fatalf("host=%s 期望状态 %s，实际 %s (%s)", host, want, chk.Status(), chk.Reason())
	}
}

func TestKnownHostsDB_ExplicitExternalParentDirWorksOnInheritedTempDir(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newTestDB(t, nil)

	extDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	extList, err := option.ParseKnownHostsList([]string{extDir.String() + "/ext_known_hosts"})
	if err != nil {
		t.Fatalf("ParseKnownHostsList: %v", err)
	}
	ep := tck.MustEndpoint(t, "ext.example.test", 22)
	key := makeRealBlobKey(t, "ssh-ed25519", []byte("external-kh-payload"), "")
	if err := db.RecordHostKey(ctx, ep, key, extList); err != nil {
		t.Fatalf("显式外部 UserKnownHostsFile 写入失败: %v", err)
	}
	req, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: key, Mode: option.StrictHostKeyCheckingYes, KnownHosts: extList,
	})
	chk, err := db.VerifyHostKey(ctx, req)
	if err != nil || !chk.IsTrusted() {
		t.Fatalf("显式外部 UserKnownHostsFile 核验失败: status=%s err=%v", chk.Status(), err)
	}

	rootFS := osfs.NewScopedRootFS()
	realSub, _ := pathalg.ParseLocalRootedDest("realdir")
	linkSub, _ := pathalg.ParseLocalRootedDest("linkdir")
	if err := rootFS.WithRoot(extDir, func(root ports.RootHandle) error {
		if mErr := root.MkdirAll(realSub, 0o700); mErr != nil {
			return mErr
		}
		return root.CreateSymlink(linkSub, "realdir")
	}); err != nil {
		t.Fatalf("构造软链目录夹具失败: %v", err)
	}
	linkList, _ := option.ParseKnownHostsList([]string{extDir.String() + "/linkdir/kh"})
	if err := db.RecordHostKey(ctx, ep, key, linkList); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("显式软链父目录必须返回 ErrSymlinkRejected，实际 %v", err)
	}
}
