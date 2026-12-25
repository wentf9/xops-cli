package hostkey_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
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

func TestKnownHostsDB_PinnedHostCertSubstitutionReturnsMismatch(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	clk := sim.NewSimClock(now)
	db, dir := newTestDB(t, func(cfg *hostkey.Config) { cfg.Clock = clk })

	pinnedKey := genSSHSigner(t)
	mitmCA := genSSHSigner(t)
	mitmHostKey := genSSHSigner(t)

	pinnedPub := pubInfoFromSSHKey(t, pinnedKey.PublicKey())
	writeRawKnownHosts(t, dir, "known_hosts",
		fmt.Sprintf("pinned.example.test %s", string(ssh.MarshalAuthorizedKey(pinnedKey.PublicKey()))))

	after := uint64(now.Add(-time.Hour).Unix())
	before := uint64(now.Add(time.Hour).Unix())
	mitmCert := signTestCert(t, mitmCA, mitmHostKey.PublicKey(), ssh.HostCert, []string{"pinned.example.test"}, after, before, nil)

	chk := verifyKey(t, db, "pinned.example.test", pubInfoFromSSHKey(t, mitmCert))
	if chk.Status() != ports.HostTrustMismatch {
		t.Fatalf("pinned regular key + MITM host cert with no @cert-authority must return HostTrustMismatch, got %s (%s)", chk.Status(), chk.Reason())
	}
	if !slices.ContainsFunc(chk.ExpectedFingerprints(), pinnedPub.Fingerprint().Equal) {
		t.Fatalf("ExpectedFingerprints must contain pinned key fingerprint %s, got %v", pinnedPub.Fingerprint(), chk.ExpectedFingerprints())
	}

	// Revoked regular key only (no active pinned key, no @cert-authority): unrelated cert is Unknown.
	revLine := fmt.Sprintf("revonly.example.test %s@revoked revonly.example.test %s",
		string(ssh.MarshalAuthorizedKey(pinnedKey.PublicKey())),
		string(ssh.MarshalAuthorizedKey(pinnedKey.PublicKey())))
	writeRawKnownHosts(t, dir, "known_hosts", revLine)
	revOnlyCert := signTestCert(t, mitmCA, mitmHostKey.PublicKey(), ssh.HostCert, []string{"revonly.example.test"}, after, before, nil)
	if chkRevOnly := verifyKey(t, db, "revonly.example.test", pubInfoFromSSHKey(t, revOnlyCert)); chkRevOnly.Status() != ports.HostTrustUnknown {
		t.Fatalf("revoked-only regular key + unrelated cert must return HostTrustUnknown, got %s (%s)", chkRevOnly.Status(), chkRevOnly.Reason())
	}
}

func TestKnownHostsDB_Port22PatternListNegationAndBracketCompat(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	clk := sim.NewSimClock(now)
	db, dir := newTestDB(t, func(cfg *hostkey.Config) { cfg.Clock = clk })

	revKey := genSSHSigner(t)
	caSigner := genSSHSigner(t)
	hostSigner := genSSHSigner(t)
	bracketKey := genSSHSigner(t)

	fixture := strings.Join([]string{
		fmt.Sprintf("@revoked *.example.com,![*]:* %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(revKey.PublicKey())))),
		fmt.Sprintf("@cert-authority *,!deny.example.com,!*.internal.test %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))),
		fmt.Sprintf("[explicit22.test]:22 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(bracketKey.PublicKey())))),
		fmt.Sprintf("[*.b22.test]:22,![deny.b22.test]:22 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(bracketKey.PublicKey())))),
	}, "\n") + "\n"
	writeRawKnownHosts(t, dir, "known_hosts", fixture)

	// 1. Pre-fix Defect 2: @revoked *.example.com,![*]:* MUST match app.example.com:22!
	if chk := verifyKey(t, db, "app.example.com", pubInfoFromSSHKey(t, revKey.PublicKey())); chk.Status() != ports.HostTrustRevoked {
		t.Fatalf("@revoked *.example.com,![*]:* on port 22 must return HostTrustRevoked, got %s (%s)", chk.Status(), chk.Reason())
	}
	// Non-22 port must be excluded by ![*]:*.
	req2222, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint:  tck.MustEndpoint(t, "app.example.com", 2222),
		Presented: pubInfoFromSSHKey(t, revKey.PublicKey()),
		Mode:      option.StrictHostKeyCheckingYes,
	})
	if chk2222, err := db.VerifyHostKey(context.Background(), req2222); err != nil || chk2222.Status() != ports.HostTrustUnknown {
		t.Fatalf("@revoked *.example.com,![*]:* on port 2222 must not match, got status=%s err=%v", chk2222.Status(), err)
	}

	// 2. OpenSSH negation fidelity: *,!deny.example.com and *,!*.internal.test MUST NOT match port 22 via synthesized [host]:22!
	after := uint64(now.Add(-time.Hour).Unix())
	before := uint64(now.Add(time.Hour).Unix())
	denyCert := signTestCert(t, caSigner, hostSigner.PublicKey(), ssh.HostCert, []string{"deny.example.com"}, after, before, nil)
	if chkDeny := verifyKey(t, db, "deny.example.com", pubInfoFromSSHKey(t, denyCert)); chkDeny.Status() != ports.HostTrustUnknown {
		t.Fatalf("@cert-authority *,!deny.example.com must NOT match deny.example.com:22, got %s (%s)", chkDeny.Status(), chkDeny.Reason())
	}
	internalCert := signTestCert(t, caSigner, hostSigner.PublicKey(), ssh.HostCert, []string{"db.internal.test"}, after, before, nil)
	if chkInt := verifyKey(t, db, "db.internal.test", pubInfoFromSSHKey(t, internalCert)); chkInt.Status() != ports.HostTrustUnknown {
		t.Fatalf("@cert-authority *,!*.internal.test must NOT match db.internal.test:22, got %s (%s)", chkInt.Status(), chkInt.Reason())
	}
	allowCert := signTestCert(t, caSigner, hostSigner.PublicKey(), ssh.HostCert, []string{"ok.example.org"}, after, before, nil)
	if chkAllow := verifyKey(t, db, "ok.example.org", pubInfoFromSSHKey(t, allowCert)); !chkAllow.IsTrusted() {
		t.Fatalf("@cert-authority *,!deny.example.com must trust ok.example.org:22, got %s (%s)", chkAllow.Status(), chkAllow.Reason())
	}

	// 3. Explicit bracketed port-22 compatibility & bracketed negation.
	if chkExp := verifyKey(t, db, "explicit22.test", pubInfoFromSSHKey(t, bracketKey.PublicKey())); !chkExp.IsTrusted() {
		t.Fatalf("[explicit22.test]:22 must match explicit22.test:22, got %s", chkExp.Status())
	}
	if chkDeny22 := verifyKey(t, db, "deny.b22.test", pubInfoFromSSHKey(t, bracketKey.PublicKey())); chkDeny22.Status() != ports.HostTrustUnknown {
		t.Fatalf("[*.b22.test]:22,![deny.b22.test]:22 must NOT match deny.b22.test:22, got %s", chkDeny22.Status())
	}
	if chkAllow22 := verifyKey(t, db, "allow.b22.test", pubInfoFromSSHKey(t, bracketKey.PublicKey())); !chkAllow22.IsTrusted() {
		t.Fatalf("[*.b22.test]:22,![deny.b22.test]:22 must match allow.b22.test:22, got %s", chkAllow22.Status())
	}
}

func TestKnownHostsDB_StrictASCIIFoldingRejectsKelvinSign(t *testing.T) {
	defer goleak.VerifyNone(t)
	db, dir := newTestDB(t, nil)
	k1 := genSSHSigner(t)
	k2 := genSSHSigner(t)
	fixture := strings.Join([]string{
		fmt.Sprintf("host\u212A.example.test %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k1.PublicKey())))),
		fmt.Sprintf("UPPER.EXAMPLE.TEST %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k2.PublicKey())))),
	}, "\n") + "\n"
	writeRawKnownHosts(t, dir, "known_hosts", fixture)

	// Kelvin sign U+212A must NOT fold to ASCII 'k'.
	if chk := verifyKey(t, db, "hostk.example.test", pubInfoFromSSHKey(t, k1.PublicKey())); chk.Status() != ports.HostTrustUnknown {
		t.Fatalf("Kelvin sign U+212A in known_hosts must NOT match ASCII 'k', got %s (%s)", chk.Status(), chk.Reason())
	}
	// Strict ASCII uppercase MUST still fold to lowercase.
	if chk := verifyKey(t, db, "upper.example.test", pubInfoFromSSHKey(t, k2.PublicKey())); !chk.IsTrusted() {
		t.Fatalf("ASCII uppercase UPPER.EXAMPLE.TEST must match upper.example.test, got %s (%s)", chk.Status(), chk.Reason())
	}
}

func TestKnownHostsDB_RevokedRegularKeyRotationSSHFPAndRecordFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sshfp := sim.NewSimDNSResolver(nil)
	db, dir := newTestDB(t, func(cfg *hostkey.Config) { cfg.DNSResolver = sshfp })

	oldKey := genSSHSigner(t)
	newKey := genSSHSigner(t)
	oldPub := pubInfoFromSSHKey(t, oldKey.PublicKey())
	newPub := pubInfoFromSSHKey(t, newKey.PublicKey())

	fixture := strings.Join([]string{
		fmt.Sprintf("rot.example.test %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(oldKey.PublicKey())))),
		fmt.Sprintf("@revoked rot.example.test %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(oldKey.PublicKey())))),
	}, "\n") + "\n"
	writeRawKnownHosts(t, dir, "known_hosts", fixture)

	ep := tck.MustEndpoint(t, "rot.example.test", 22)
	// Presenting revoked old key must still return Revoked.
	if chkOld := verifyKey(t, db, "rot.example.test", oldPub); chkOld.Status() != ports.HostTrustRevoked {
		t.Fatalf("revoked key must return HostTrustRevoked, got %s", chkOld.Status())
	}
	// Presenting rotated new key without SSHFP must return Unknown with empty ExpectedFingerprints (not Mismatch!).
	reqNew, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: newPub, Mode: option.StrictHostKeyCheckingYes,
	})
	chkNoDNS, err := db.VerifyHostKeyWithPolicy(ctx, reqNew, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSNo)
	if err != nil || chkNoDNS.Status() != ports.HostTrustUnknown || len(chkNoDNS.ExpectedFingerprints()) != 0 {
		t.Fatalf("revoked regular entry must not pollute ExpectedFingerprints: status=%s expected=%v err=%v",
			chkNoDNS.Status(), chkNoDNS.ExpectedFingerprints(), err)
	}
	// Presenting rotated new key WITH DNSSEC-authenticated SSHFP must succeed via SSHFP fallback!
	sum256 := sha256.Sum256(newPub.WireBlob())
	rec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})
	sshfp.SetRecords(ep.Host(), rec)
	chkDNS, err := db.VerifyHostKeyWithPolicy(ctx, reqNew, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSYes)
	if err != nil || chkDNS.Status() != ports.HostTrustTrusted {
		t.Fatalf("rotated key after revocation must allow DNSSEC SSHFP fallback, got status=%s err=%v", chkDNS.Status(), err)
	}

	// RecordHostKey on a revoked-only entry must fail-closed with ErrHostKeyRevoked and never duplicate it!
	revOnlyFixture := fmt.Sprintf("@revoked revrec.example.test %s", string(ssh.MarshalAuthorizedKey(oldKey.PublicKey())))
	writeRawKnownHosts(t, dir, "known_hosts", revOnlyFixture)
	epRevRec := tck.MustEndpoint(t, "revrec.example.test", 22)
	if rErr := db.RecordHostKey(ctx, epRevRec, oldPub, option.UnsetKnownHostsList()); !errors.Is(rErr, ports.ErrHostKeyRevoked) {
		t.Fatalf("RecordHostKey on @revoked key must return ErrHostKeyRevoked, got %v", rErr)
	}
	dest, _ := pathalg.ParseLocalRootedDest("known_hosts")
	lim, _ := ports.NewReadLimits(1 << 20)
	var afterRaw []byte
	if err := osfs.NewScopedRootFS().WithRoot(dir, func(root ports.RootHandle) error {
		var rErr error
		afterRaw, rErr = root.ReadAllBounded(dest, lim)
		return rErr
	}); err != nil {
		t.Fatalf("ReadAllBounded: %v", err)
	}
	if string(afterRaw) != revOnlyFixture {
		t.Fatalf("RecordHostKey must not modify/duplicate @revoked entry, got:\n%s", string(afterRaw))
	}
}

func TestKnownHostsDB_AlgoWireBlobConsistencyAndCertTypeMismatch(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	clk := sim.NewSimClock(now)
	db, dir := newTestDB(t, func(cfg *hostkey.Config) { cfg.Clock = clk })

	edKey := genSSHSigner(t)
	caKey := genSSHSigner(t)
	edBlobB64 := base64.StdEncoding.EncodeToString(edKey.PublicKey().Marshal())

	after := uint64(now.Add(-time.Hour).Unix())
	before := uint64(now.Add(time.Hour).Unix())
	validCert := signTestCert(t, caKey, edKey.PublicKey(), ssh.HostCert, []string{"cert.example.test"}, after, before, nil)
	certBlobB64 := base64.StdEncoding.EncodeToString(validCert.Marshal())

	fixture := strings.Join([]string{
		// Mismatched algorithm column (claims ssh-rsa, wire blob is ssh-ed25519).
		"badalgo.example.test ssh-rsa " + edBlobB64,
		// Raw host cert on regular line must be rejected as malformed.
		"rawcert.example.test " + validCert.Type() + " " + certBlobB64,
		// Valid @cert-authority for cert.example.test.
		fmt.Sprintf("@cert-authority cert.example.test %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caKey.PublicKey())))),
		// Valid @revoked line revoking a specific host certificate blob.
		"@revoked revcert.example.test " + validCert.Type() + " " + certBlobB64,
	}, "\n") + "\n"
	writeRawKnownHosts(t, dir, "known_hosts", fixture)

	// 1. Mismatched algo column must be skipped (not trusted, not in PreferredAlgorithms).
	if chk := verifyKey(t, db, "badalgo.example.test", pubInfoFromSSHKey(t, edKey.PublicKey())); chk.Status() != ports.HostTrustUnknown {
		t.Fatalf("mismatched algo/wire-blob line must be ignored, got %s (%s)", chk.Status(), chk.Reason())
	}
	algos, err := db.PreferredAlgorithms(context.Background(), tck.MustEndpoint(t, "badalgo.example.test", 22), option.UnsetKnownHostsList())
	if err != nil || len(algos) != 0 {
		t.Fatalf("mismatched algo/wire-blob line must not appear in PreferredAlgorithms, got %v err=%v", algos, err)
	}

	// 2. Spoofed presented.Algorithm() != cert.Type() must return HostTrustMismatch!
	blob := validCert.Marshal()
	spoofedCertInfo, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   ssh.CertAlgoRSAv01,
		Fingerprint: inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob)),
		WireBlob:    blob,
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo: %v", err)
	}
	if chk := verifyKey(t, db, "cert.example.test", spoofedCertInfo); chk.Status() != ports.HostTrustMismatch {
		t.Fatalf("cert.Type() != presented.Algorithm() must return HostTrustMismatch, got %s (%s)", chk.Status(), chk.Reason())
	}

	// 3. @revoked certificate line must still revoke the certificate!
	if chk := verifyKey(t, db, "revcert.example.test", pubInfoFromSSHKey(t, validCert)); chk.Status() != ports.HostTrustRevoked {
		t.Fatalf("@revoked certificate entry must return HostTrustRevoked, got %s (%s)", chk.Status(), chk.Reason())
	}

	// 4. Properly CA-signed empty-principals host cert must return HostTrustMismatch.
	emptyPrincipalSigned := signEmptyPrincipalTestCert(t, caKey, edKey.PublicKey(), after, before)
	if chk := verifyKey(t, db, "cert.example.test", pubInfoFromSSHKey(t, emptyPrincipalSigned)); chk.Status() != ports.HostTrustMismatch {
		t.Fatalf("properly CA-signed empty-principals cert must return HostTrustMismatch, got %s (%s)", chk.Status(), chk.Reason())
	}

	// 5. Cert wire blob disguised under a non-cert algorithm label must fail-closed on both VerifyHostKey and RecordHostKey.
	smuggledCertInfo, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   ssh.KeyAlgoED25519,
		Fingerprint: inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob)),
		WireBlob:    blob,
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo(smuggled): %v", err)
	}
	if chk := verifyKey(t, db, "cert.example.test", smuggledCertInfo); chk.Status() != ports.HostTrustMismatch {
		t.Fatalf("cert wire blob disguised as ssh-ed25519 must return HostTrustMismatch, got %s (%s)", chk.Status(), chk.Reason())
	}
	if rErr := db.RecordHostKey(context.Background(), tck.MustEndpoint(t, "cert.example.test", 22), smuggledCertInfo, option.UnsetKnownHostsList()); !errors.Is(rErr, ports.ErrInvalidArgument) {
		t.Fatalf("RecordHostKey must reject cert wire blob disguised as ssh-ed25519, got %v", rErr)
	}
}
