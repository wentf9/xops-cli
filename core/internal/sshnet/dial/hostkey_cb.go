package dial

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	globalKnownHostsAlgoProvider interface {
		PreferredAlgorithmsWithGlobal(ctx context.Context, endpoint netaddr.Endpoint, userKnownHosts, globalKnownHosts option.KnownHostsList) ([]string, error)
	}
	policyHostTrustVerifier interface {
		VerifyHostKeyWithPolicy(ctx context.Context, req ports.HostTrustRequest, globalKnownHosts option.KnownHostsList, verifyDNS option.VerifyHostKeyDNSMode) (ports.HostTrustCheck, error)
	}
	hashedHostKeyRecorder interface {
		RecordHostKeyWithHash(ctx context.Context, endpoint netaddr.Endpoint, key ports.PublicKeyInfo, knownHosts option.KnownHostsList, hashHostnames bool) error
	}
)

func (d *Dialer) preferredHostKeyAlgos(ctx context.Context, ep netaddr.Endpoint, tp plan.TransportPolicySpec) ([]string, error) {
	if gp, ok := d.hostTrust.(globalKnownHostsAlgoProvider); ok {
		return gp.PreferredAlgorithmsWithGlobal(ctx, ep, tp.UserKnownHostsFiles(), tp.GlobalKnownHostsFiles())
	}
	return d.hostTrust.PreferredAlgorithms(ctx, ep, tp.UserKnownHostsFiles())
}

// buildHostKeyCallback 构造严格经 ports.HostTrustPort 裁决的 ssh.HostKeyCallback（绝不使用 InsecureIgnoreHostKey）。
func (d *Dialer) buildHostKeyCallback(ctx context.Context, hop plan.HopSpec) ssh.HostKeyCallback {
	tp := hop.Transport()
	mode := tp.StrictHostKeyChecking()
	knownHosts := tp.UserKnownHostsFiles()
	ep := hop.Endpoint()
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		pubInfo, err := keysigner.PublicKeyInfoFromSSH(key)
		if err != nil {
			return err
		}
		req, err := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
			Endpoint:   ep,
			Presented:  pubInfo,
			Mode:       mode,
			KnownHosts: knownHosts,
		})
		if err != nil {
			return err
		}
		chk, err := d.verifyHostKey(ctx, req, tp)
		if err != nil {
			return err
		}
		return d.enforceHostTrustCheck(ctx, hop, pubInfo, chk)
	}
}

func (d *Dialer) verifyHostKey(ctx context.Context, req ports.HostTrustRequest, tp plan.TransportPolicySpec) (ports.HostTrustCheck, error) {
	var (
		chk ports.HostTrustCheck
		err error
	)
	if pv, ok := d.hostTrust.(policyHostTrustVerifier); ok {
		chk, err = pv.VerifyHostKeyWithPolicy(ctx, req, tp.GlobalKnownHostsFiles(), tp.VerifyHostKeyDNS())
	} else {
		chk, err = d.hostTrust.VerifyHostKey(ctx, req)
	}
	if err != nil {
		return chk, err
	}
	return d.applyFallbackSSHFP(ctx, req, tp.VerifyHostKeyDNS(), chk)
}

func (d *Dialer) applyFallbackSSHFP(
	ctx context.Context,
	req ports.HostTrustRequest,
	verifyDNS option.VerifyHostKeyDNSMode,
	chk ports.HostTrustCheck,
) (ports.HostTrustCheck, error) {
	if d.sshfpLookup == nil || chk.Status() != ports.HostTrustUnknown || strings.HasSuffix(req.Presented().Algorithm(), "-cert-v01@openssh.com") {
		return chk, nil
	}
	if verifyDNS != option.VerifyHostKeyDNSYes && verifyDNS != option.VerifyHostKeyDNSAsk {
		return chk, nil
	}
	host := req.Endpoint().Host()
	if host.IsIP() {
		return chk, nil
	}
	recs, err := d.sshfpLookup.LookupSSHFP(ctx, host)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return chk, nil
		}
		return chk, err
	}
	matched, conflict := matchDialSSHFPRecords(recs, req.Presented())
	if conflict {
		return ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
			Endpoint:  req.Endpoint(),
			Presented: req.Presented(),
			Status:    ports.HostTrustMismatch,
			Reason:    "presented host key conflicts with DNSSEC-authenticated SSHFP",
		})
	}
	if matched && verifyDNS == option.VerifyHostKeyDNSYes {
		return ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
			Endpoint:  req.Endpoint(),
			Presented: req.Presented(),
			Status:    ports.HostTrustTrusted,
			Reason:    "verified via DNSSEC-authenticated SSHFP",
		})
	}
	return chk, nil
}

func matchDialSSHFPRecords(recs []ports.SSHFPRecord, key ports.PublicKeyInfo) (matched, conflict bool) {
	var has256, has1 bool
	for _, r := range recs {
		if !r.IsValid() || !r.Authenticated() {
			continue
		}
		if r.FingerprintType() == 2 {
			has256 = true
		} else if r.FingerprintType() == 1 {
			has1 = true
		}
	}
	if !has256 && !has1 {
		return false, false
	}
	algoNum, ok := dialSSHFPAlgoNum(key.Algorithm())
	if !ok {
		return false, true
	}
	blob := key.WireBlob()
	if has256 {
		sum := sha256.Sum256(blob)
		okMatch := hasAuthSSHFPMatch(recs, algoNum, 2, sum[:])
		return okMatch, !okMatch
	}
	sum := sha1.Sum(blob)
	okMatch := hasAuthSSHFPMatch(recs, algoNum, 1, sum[:])
	return okMatch, !okMatch
}

func hasAuthSSHFPMatch(recs []ports.SSHFPRecord, algoNum, fpType uint8, want []byte) bool {
	for _, r := range recs {
		if r.IsValid() && r.Authenticated() && r.Algorithm() == algoNum && r.FingerprintType() == fpType && subtle.ConstantTimeCompare(r.Digest(), want) == 1 {
			return true
		}
	}
	return false
}

func dialSSHFPAlgoNum(algo string) (uint8, bool) {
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

func (d *Dialer) recordHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo) error {
	tp := hop.Transport()
	if hr, ok := d.hostTrust.(hashedHostKeyRecorder); ok {
		return hr.RecordHostKeyWithHash(ctx, hop.Endpoint(), pub, tp.UserKnownHostsFiles(), tp.HashKnownHosts())
	}
	return d.hostTrust.RecordHostKey(ctx, hop.Endpoint(), pub, tp.UserKnownHostsFiles())
}

func (d *Dialer) enforceHostTrustCheck(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo, chk ports.HostTrustCheck) error {
	if strings.HasSuffix(pub.Algorithm(), "-cert-v01@openssh.com") {
		return enforceHostCertTrustCheck(hop, pub, chk)
	}
	switch chk.Status() {
	case ports.HostTrustTrusted:
		return nil
	case ports.HostTrustRevoked:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyRevoked, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	case ports.HostTrustMismatch:
		return d.handleHostKeyMismatch(hop, pub)
	case ports.HostTrustUnknown:
		return d.handleUnknownHostKey(ctx, hop, pub)
	default:
		return domi18n.EF(ports.ErrHostKeyUnknown, domi18n.KeyDialUnknownHostTrustStatus, domi18n.Str("status", chk.Status().String()))
	}
}

// enforceHostCertTrustCheck 对 SSH 主机证书在全部模式（含 accept-new/ask/no）下严格失败关闭：
// 仅放行经 @cert-authority 完整验签且未吊销的 HostTrustTrusted 证书，严禁 TOFU 放行或落盘未验证证书。
func enforceHostCertTrustCheck(hop plan.HopSpec, pub ports.PublicKeyInfo, chk ports.HostTrustCheck) error {
	switch chk.Status() {
	case ports.HostTrustTrusted:
		return nil
	case ports.HostTrustRevoked:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyRevoked, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	case ports.HostTrustMismatch:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyMismatch, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+"): "+chk.Reason())
	case ports.HostTrustUnknown:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	default:
		return domi18n.EF(ports.ErrHostKeyUnknown, domi18n.KeyDialUnknownHostTrustStatus, domi18n.Str("status", chk.Status().String()))
	}
}

// handleHostKeyMismatch 严格拦截主机密钥变更；仅在显式 StrictHostKeyChecking=no 且认证不含密码/质询凭据时放行，
// 防止凭据暴露给潜在中间人（遵循 OpenSSH 原生安全边界）。
func (d *Dialer) handleHostKeyMismatch(hop plan.HopSpec, pub ports.PublicKeyInfo) error {
	if hop.Transport().StrictHostKeyChecking() == option.StrictHostKeyCheckingNo && authAllowsInsecureMismatch(hop.Auth()) {
		return nil
	}
	return domi18n.WrapSentinelDetail(ports.ErrHostKeyMismatch, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
}

func (d *Dialer) handleUnknownHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo) error {
	tp := hop.Transport()
	switch tp.StrictHostKeyChecking() {
	case option.StrictHostKeyCheckingAcceptNew:
		if err := d.recordHostKey(ctx, hop, pub); err != nil {
			return domi18n.Wrap(err, domi18n.KeyDialHostKeyRecordFailed)
		}
		return nil
	case option.StrictHostKeyCheckingNo:
		_ = d.recordHostKey(ctx, hop, pub)
		return nil
	case option.StrictHostKeyCheckingAsk:
		return d.confirmAndRecordUnknownHostKey(ctx, hop, pub)
	case option.StrictHostKeyCheckingYes, option.StrictHostKeyCheckingUnset:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	default:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	}
}

func (d *Dialer) confirmAndRecordUnknownHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo) error {
	tp := hop.Transport()
	if tp.BatchMode() || d.interaction == nil || !d.interaction.CanInteract() {
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	}
	titleMsg := domi18n.NewMessage(domi18n.KeyInteractHostKeyTitle)
	bodyMsg := domi18n.NewMessage(
		domi18n.KeyInteractHostKeyBody,
		domi18n.BoundStr("algorithm", pub.Algorithm()),
		domi18n.BoundStr("fingerprint", pub.Fingerprint().String()),
		domi18n.BoundStr("endpoint", hop.Endpoint().String()),
	)
	req, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:        titleMsg.Canonical(),
		Message:      bodyMsg.Canonical(),
		Subject:      hop.Endpoint().String(),
		Risk:         security.RiskModerate,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if err != nil {
		return err
	}
	verdict, err := d.interaction.Confirm(ctx, req)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrHostKeyUnknown, err)
	}
	if !verdict.Allowed() {
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	}
	if err := d.recordHostKey(ctx, hop, pub); err != nil {
		return domi18n.Wrap(err, domi18n.KeyDialHostKeyRecordFailed)
	}
	return nil
}

// authAllowsInsecureMismatch 仅对非密码/非质询的纯公钥或 Agent 认证放行 Mismatch 豁免，其余及未知变体一律失败关闭。
func authAllowsInsecureMismatch(m inventory.AuthMethod) bool {
	if m == nil || !m.IsValid() {
		return false
	}
	switch v := m.(type) {
	case *inventory.AuthPrivateKey, *inventory.AuthAgent:
		return true
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive:
		return false
	case *inventory.AuthComposite:
		methods := v.Methods()
		return len(methods) > 0 && !slices.ContainsFunc(methods, func(sub inventory.AuthMethod) bool {
			return !authAllowsInsecureMismatch(sub)
		})
	default:
		return false
	}
}

// orderHostKeyAlgorithms 将信任库偏好算法（在 allowed 策略允许范围内）前置，其余允许算法按原策略顺序保留。
func orderHostKeyAlgorithms(allowed, preferred []string) []string {
	if len(preferred) == 0 {
		return slices.Clone(allowed)
	}
	out := make([]string, 0, len(allowed))
	for _, p := range preferred {
		for _, expanded := range expandPreferredHostKeyAlgo(p) {
			if slices.Contains(allowed, expanded) && !slices.Contains(out, expanded) {
				out = append(out, expanded)
			}
		}
	}
	for _, a := range allowed {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func expandPreferredHostKeyAlgo(algo string) []string {
	if algo == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{algo}
}
