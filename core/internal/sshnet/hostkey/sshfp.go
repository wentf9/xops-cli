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

// verifyViaSSHFP 协作 ports.DNSResolverPort 校验 DNSSEC 已认证（Authenticated==true）的 SSHFP 记录：
//   - IP 字面量不执行 DNS SSHFP 查询（遵循 RFC 4255）；
//   - 委托单源 EvaluateSSHFPRecords 执行按公钥算法粒度的 SHA-256 防降级与冲突裁决。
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

// EvaluateSSHFPRecords 对给定主机的 DNS SSHFP 记录与服务端呈递公钥执行 RFC 4255 / RFC 6594 单源核验：
//   - 仅采信 IsValid() && Authenticated()（DNSSEC AD=1）记录，未认证记录绝不授予信任且不触发冲突；
//   - 按匹配公钥算法 algoNum 粒度实施 SHA-256 防降级：当同算法存在已认证 SHA-256（type=2）记录时，
//     拒绝回退比对该算法的 SHA-1（type=1）记录，且绝不误杀主机上其他算法的合法 SSHFP 记录；
//   - 若主机存在任意算法的已认证 SSHFP 记录但未能匹配当前呈递公钥，严格返回 mismatch=true（Fail-Closed）。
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
