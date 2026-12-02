package dial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	globalKnownHostsAlgoProvider interface {
		PreferredAlgorithmsWithGlobal(ctx context.Context, endpoint netaddr.Endpoint, userKnownHosts, globalKnownHosts option.KnownHostsList) ([]string, error)
	}
	policyHostTrustVerifier interface {
		VerifyHostKeyWithPolicy(ctx context.Context, req ports.HostTrustRequest, globalKnownHosts option.KnownHostsList, verifyDNS option.VerifyHostKeyDNSMode) (ports.HostTrustCheck, error)
	}
	sshfpPolicyCapable interface {
		HandlesVerifyHostKeyDNS() bool
	}
	hostTrustCheckObserver interface {
		ObserveHostTrustCheck(chk ports.HostTrustCheck)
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

const rekeyHostKeyVerifyTimeout = 10 * time.Second

type hostKeyVerifyState struct {
	handshakeDone atomic.Bool
	mu            sync.Mutex
	verifiedFP    inventory.KeyFingerprint
}

func (s *hostKeyVerifyState) markHandshakeDone() {
	s.handshakeDone.Store(true)
}

func (s *hostKeyVerifyState) recordVerified(fp inventory.KeyFingerprint) {
	if !fp.IsValid() {
		return
	}
	s.mu.Lock()
	if !s.verifiedFP.IsValid() {
		s.verifiedFP = fp
	}
	s.mu.Unlock()
}

func (s *hostKeyVerifyState) verifiedFingerprint() inventory.KeyFingerprint {
	s.mu.Lock()
	fp := s.verifiedFP
	s.mu.Unlock()
	return fp
}

// buildHostKeyCallback 构造严格经 ports.HostTrustPort 裁决的 ssh.HostKeyCallback（绝不使用 InsecureIgnoreHostKey），
// 并返回握手完成切换函数：握手期内绑定 hsCtx 与 pauseDeadline，握手结束后切至独立有界上下文校验重协商密钥且禁止降级/交互弹窗。
func (d *Dialer) buildHostKeyCallback(ctx context.Context, hop plan.HopSpec, pauseDeadline func() func()) (ssh.HostKeyCallback, func()) {
	tp := hop.Transport()
	mode := tp.StrictHostKeyChecking()
	knownHosts := tp.UserKnownHostsFiles()
	ep := hop.Endpoint()
	state := &hostKeyVerifyState{}
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		pubInfo, err := keysigner.PublicKeyInfoFromSSH(key)
		if err != nil {
			return err
		}
		if state.handshakeDone.Load() {
			return d.verifyRekeyHostKey(hop, pubInfo, state.verifiedFingerprint())
		}
		if prevFP := state.verifiedFingerprint(); prevFP.IsValid() && !pubInfo.Fingerprint().Equal(prevFP) {
			return domi18n.WrapSentinelDetail(ports.ErrHostKeyMismatch, nil, ep.String()+" ("+pubInfo.Fingerprint().String()+")")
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
		emitDiag(ctx, d.diagSink, 1, "sshnet.dial.hostkey", ep.String(),
			fmt.Sprintf("host key %s (%s) status=%s mode=%s", pubInfo.Algorithm(), pubInfo.Fingerprint(), chk.Status(), mode))
		if err := d.enforceHostTrustCheck(ctx, hop, pubInfo, chk, pauseDeadline); err != nil {
			return err
		}
		state.recordVerified(pubInfo.Fingerprint())
		return nil
	}
	return cb, state.markHandshakeDone
}

// verifyRekeyHostKey 处理握手完成后的 SSH_MSG_KEXINIT 密钥重协商主机密钥核验：
// 不复用已取消的握手 hsCtx，不暂停握手截止，不触发交互确认；
// 强制要求对端密钥指纹与首次握手已核验指纹一致，并在独立有界上下文中复核信任库（拦截事后吊销或过期证书）。
func (d *Dialer) verifyRekeyHostKey(hop plan.HopSpec, pubInfo ports.PublicKeyInfo, verifiedFP inventory.KeyFingerprint) error {
	ep := hop.Endpoint()
	rekeyCtx, cancel := context.WithTimeout(context.Background(), rekeyHostKeyVerifyTimeout)
	defer cancel()
	if !verifiedFP.IsValid() || !pubInfo.Fingerprint().Equal(verifiedFP) {
		emitDiag(rekeyCtx, d.diagSink, 1, "sshnet.dial.hostkey", ep.String(),
			fmt.Sprintf("rekey rejected: host key %s (%s) differs from initial handshake", pubInfo.Algorithm(), pubInfo.Fingerprint()))
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyMismatch, nil, ep.String()+" ("+pubInfo.Fingerprint().String()+")")
	}
	tp := hop.Transport()
	req, err := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint:   ep,
		Presented:  pubInfo,
		Mode:       tp.StrictHostKeyChecking(),
		KnownHosts: tp.UserKnownHostsFiles(),
	})
	if err != nil {
		return err
	}
	chk, err := d.verifyHostKey(rekeyCtx, req, tp)
	if err != nil {
		return err
	}
	emitDiag(rekeyCtx, d.diagSink, 2, "sshnet.dial.hostkey", ep.String(),
		fmt.Sprintf("rekey host key %s (%s) status=%s mode=%s", pubInfo.Algorithm(), pubInfo.Fingerprint(), chk.Status(), tp.StrictHostKeyChecking()))
	return d.enforceRekeyHostTrustCheck(hop, pubInfo, chk)
}

func (d *Dialer) enforceRekeyHostTrustCheck(hop plan.HopSpec, pub ports.PublicKeyInfo, chk ports.HostTrustCheck) error {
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
		// StrictHostKeyChecking=no 首次握手可能未写入 known_hosts（如 /dev/null），仅在指纹与首握完全一致时放行重协商。
		if hop.Transport().StrictHostKeyChecking() == option.StrictHostKeyCheckingNo {
			return nil
		}
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	default:
		return domi18n.EF(ports.ErrHostKeyUnknown, domi18n.KeyDialUnknownHostTrustStatus, domi18n.Str("status", chk.Status().String()))
	}
}

func (d *Dialer) hostTrustHandlesSSHFP() bool {
	if sshfpCap, ok := d.hostTrust.(sshfpPolicyCapable); ok {
		return sshfpCap.HandlesVerifyHostKeyDNS()
	}
	_, hasPolicy := d.hostTrust.(policyHostTrustVerifier)
	return hasPolicy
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
	// 底层信任库已实际执行 VerifyHostKeyDNS 策略核验（如已注入 DNSResolver 的 KnownHostsDB）时直接返回，
	// 杜绝重复触发第二次 DNS SSHFP 查询；否则由 Dialer.DNSResolver 执行兜底核验并回写观测器状态。
	if d.hostTrustHandlesSSHFP() {
		return chk, nil
	}
	updated, err := d.applyFallbackSSHFP(ctx, req, tp.VerifyHostKeyDNS(), chk)
	if err != nil {
		return updated, err
	}
	if obs, ok := d.hostTrust.(hostTrustCheckObserver); ok && updated.Status() != chk.Status() {
		obs.ObserveHostTrustCheck(updated)
	}
	return updated, nil
}

func (d *Dialer) applyFallbackSSHFP(
	ctx context.Context,
	req ports.HostTrustRequest,
	verifyDNS option.VerifyHostKeyDNSMode,
	chk ports.HostTrustCheck,
) (ports.HostTrustCheck, error) {
	if d.dnsResolver == nil || chk.Status() != ports.HostTrustUnknown || strings.HasSuffix(req.Presented().Algorithm(), "-cert-v01@openssh.com") {
		return chk, nil
	}
	if verifyDNS != option.VerifyHostKeyDNSYes && verifyDNS != option.VerifyHostKeyDNSAsk {
		return chk, nil
	}
	host := req.Endpoint().Host()
	if host.IsIP() {
		return chk, nil
	}
	recs, err := d.lookupSSHFPRecords(ctx, host)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return chk, nil
		}
		return chk, err
	}
	matched, _, mismatch := hostkey.EvaluateSSHFPRecords(req.Presented(), recs)
	if mismatch {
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

func (d *Dialer) lookupSSHFPRecords(ctx context.Context, host netaddr.CanonicalHost) ([]ports.SSHFPRecord, error) {
	res, err := d.dnsResolver.LookupSSHFP(ctx, host)
	if err != nil {
		return nil, err
	}
	return res.Records(), nil
}

func (d *Dialer) recordHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo) error {
	tp := hop.Transport()
	if hr, ok := d.hostTrust.(hashedHostKeyRecorder); ok {
		return hr.RecordHostKeyWithHash(ctx, hop.Endpoint(), pub, tp.UserKnownHostsFiles(), tp.HashKnownHosts())
	}
	return d.hostTrust.RecordHostKey(ctx, hop.Endpoint(), pub, tp.UserKnownHostsFiles())
}

func (d *Dialer) enforceHostTrustCheck(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo, chk ports.HostTrustCheck, pauseDeadline func() func()) error {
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
		return d.handleUnknownHostKey(ctx, hop, pub, pauseDeadline)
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

func (d *Dialer) handleUnknownHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo, pauseDeadline func() func()) error {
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
		return d.confirmAndRecordUnknownHostKey(ctx, hop, pub, pauseDeadline)
	case option.StrictHostKeyCheckingYes, option.StrictHostKeyCheckingUnset:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	default:
		return domi18n.WrapSentinelDetail(ports.ErrHostKeyUnknown, nil, hop.Endpoint().String()+" ("+pub.Fingerprint().String()+")")
	}
}

func (d *Dialer) confirmAndRecordUnknownHostKey(ctx context.Context, hop plan.HopSpec, pub ports.PublicKeyInfo, pauseDeadline func() func()) error {
	tp := hop.Transport()
	if tp.BatchMode() || d.interaction == nil || !ports.CanPromptSecret(d.interaction) {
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
		AllowAskpass: true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if err != nil {
		return err
	}
	if pauseDeadline != nil {
		if resume := pauseDeadline(); resume != nil {
			defer resume()
		}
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
