package hostkey

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

type sshfpVerdict uint8

const (
	sshfpNone sshfpVerdict = iota
	sshfpMatched
	sshfpMismatch
)

// verifyViaSSHFP 按 RFC 4255 跳过 IP 字面量，其余委托 EvaluateSSHFPRecords 核验已认证 SSHFP。
func (db *KnownHostsDB) verifyViaSSHFP(ctx context.Context, host netaddr.CanonicalHost, key ports.PublicKeyInfo) (sshfpVerdict, error) {
	if host.IsIP() {
		return sshfpNone, nil
	}
	res, err := db.dnsResolver.LookupSSHFP(ctx, host)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return sshfpNone, nil
		}
		return sshfpNone, err
	}
	matched, _, mismatch := EvaluateSSHFPRecords(key, res.Records())
	if matched {
		return sshfpMatched, nil
	}
	if mismatch {
		return sshfpMismatch, nil
	}
	return sshfpNone, nil
}

func EvaluateSSHFPRecords(key ports.PublicKeyInfo, records []ports.SSHFPRecord) (matched, dnssec, mismatch bool) {
	if !hasAnyAuthenticatedSSHFP(records) {
		return false, false, false
	}
	if !key.IsValid() {
		return false, true, true
	}
	algoNum, algoOK := sshfpAlgorithmNumber(key.Algorithm())
	if !algoOK {
		return false, true, true
	}
	blob := key.WireBlob()
	if hasAuthenticatedSSHFPForAlgo(records, algoNum, 2) {
		sum256 := sha256.Sum256(blob)
		if matchAuthSSHFPDigest(records, algoNum, 2, sum256[:]) {
			return true, true, false
		}
		return false, true, true
	}
	sum1 := sha1.Sum(blob)
	if matchAuthSSHFPDigest(records, algoNum, 1, sum1[:]) {
		return true, true, false
	}
	return false, true, true
}

func hasAnyAuthenticatedSSHFP(records []ports.SSHFPRecord) bool {
	for _, r := range records {
		if r.IsValid() && r.Authenticated() && (r.FingerprintType() == 1 || r.FingerprintType() == 2) {
			return true
		}
	}
	return false
}

func hasAuthenticatedSSHFPForAlgo(records []ports.SSHFPRecord, algoNum, fpType uint8) bool {
	for _, r := range records {
		if r.IsValid() && r.Authenticated() && r.Algorithm() == algoNum && r.FingerprintType() == fpType {
			return true
		}
	}
	return false
}

func matchAuthSSHFPDigest(recs []ports.SSHFPRecord, algoNum, fpType uint8, want []byte) bool {
	for _, r := range recs {
		if !r.IsValid() || !r.Authenticated() || r.Algorithm() != algoNum || r.FingerprintType() != fpType {
			continue
		}
		if subtle.ConstantTimeCompare(r.Digest(), want) == 1 {
			return true
		}
	}
	return false
}

func sshfpAlgorithmNumber(algo string) (uint8, bool) {
	switch algo {
	case "ssh-rsa":
		return 1, true
	case "ssh-dss":
		return 2, true
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return 3, true
	case "ssh-ed25519":
		return 4, true
	default:
		return 0, false
	}
}
