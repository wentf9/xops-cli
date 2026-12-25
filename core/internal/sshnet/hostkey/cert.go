package hostkey

import (
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

func IsHostCertificateAlgorithm(algo string) bool {
	return strings.HasSuffix(algo, "-cert-v01@openssh.com")
}

func hostCertPreferredAlgorithms() []string {
	return []string{
		ssh.CertAlgoED25519v01,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoRSASHA256v01,
		ssh.CertAlgoRSAv01,
	}
}

func evaluateHostCertTrust(
	ep netaddr.Endpoint,
	presented ports.PublicKeyInfo,
	entries []parsedEntry,
	nowFn func() time.Time,
) ports.HostTrustCheckSpec {
	spec := ports.HostTrustCheckSpec{
		Endpoint:  ep,
		Presented: presented,
		Status:    ports.HostTrustUnknown,
		Reason:    "untrusted SSH host certificate",
	}
	revokedBlobs := collectRevokedBlobs(entries, ep)
	if isBlobRevoked(presented.WireBlob(), revokedBlobs) {
		spec.Status = ports.HostTrustRevoked
		spec.Reason = "host certificate, host key, or CA key is explicitly marked @revoked"
		return spec
	}
	cert, err := parseHostCertificate(presented.WireBlob())
	if err != nil {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "invalid SSH host certificate"
		return spec
	}
	if isBlobRevoked(cert.Key.Marshal(), revokedBlobs) || isBlobRevoked(cert.SignatureKey.Marshal(), revokedBlobs) {
		spec.Status = ports.HostTrustRevoked
		spec.Reason = "host certificate, host key, or CA key is explicitly marked @revoked"
		return spec
	}
	caBlobs := collectActiveCertAuthoritiesAndExpected(ep, entries, revokedBlobs, &spec)
	if cert.Type() != presented.Algorithm() {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "SSH host certificate type does not match presented algorithm"
		return spec
	}
	if cert.CertType != ssh.HostCert {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "SSH certificate is not a host certificate"
		return spec
	}
	if len(cert.CriticalOptions) > 0 {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "SSH host certificate contains unsupported critical options"
		return spec
	}
	if len(cert.ValidPrincipals) == 0 {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "SSH host certificate has no valid principals"
		return spec
	}
	if len(caBlobs) == 0 {
		if len(spec.ExpectedFingerprints) > 0 {
			spec.Status = ports.HostTrustMismatch
			spec.Reason = "presented host certificate does not match pinned known_hosts key"
			return spec
		}
		spec.Status = ports.HostTrustUnknown
		spec.Reason = "no matching @cert-authority for SSH host certificate"
		return spec
	}
	return verifyHostCertAgainstAuthorities(ep, cert, caBlobs, nowFn, spec)
}

func parseHostCertificate(wireBlob []byte) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(wireBlob)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert == nil || cert.Key == nil || cert.SignatureKey == nil || cert.Signature == nil {
		return nil, ports.ErrInvalidArgument
	}
	return cert, nil
}

func collectActiveCertAuthoritiesAndExpected(
	ep netaddr.Endpoint,
	entries []parsedEntry,
	revokedBlobs [][]byte,
	spec *ports.HostTrustCheckSpec,
) [][]byte {
	var caBlobs [][]byte
	for _, e := range entries {
		if !e.matchesEndpoint(ep) || isBlobRevoked(e.wireBlob, revokedBlobs) {
			continue
		}
		switch e.marker {
		case markerCertAuthority:
			caBlobs = append(caBlobs, e.wireBlob)
		case markerRegular:
			if !slices.ContainsFunc(spec.ExpectedFingerprints, e.fingerprint.Equal) {
				spec.ExpectedFingerprints = append(spec.ExpectedFingerprints, e.fingerprint)
			}
		}
	}
	return caBlobs
}

func verifyHostCertAgainstAuthorities(
	ep netaddr.Endpoint,
	cert *ssh.Certificate,
	caBlobs [][]byte,
	nowFn func() time.Time,
	spec ports.HostTrustCheckSpec,
) ports.HostTrustCheckSpec {
	sigKeyWire := cert.SignatureKey.Marshal()
	if !slices.ContainsFunc(caBlobs, func(b []byte) bool { return keyBlobEqual(b, sigKeyWire) }) {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "host certificate CA is not trusted by matching @cert-authority"
		return spec
	}
	checker := &ssh.CertChecker{Clock: nowFn}
	if err := checker.CheckCert(ep.Host().String(), cert); err != nil {
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "host certificate verification failed: " + err.Error()
		return spec
	}
	spec.Status = ports.HostTrustTrusted
	spec.Reason = ""
	return spec
}
