package keysigner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// NoReadFSPubkeyInput 聚合无本地 OperatorReadFS 路径（MCP 或仅注入 KeySignerPort/Agent）的公钥编排参数。
type NoReadFSPubkeyInput struct {
	Ctx            context.Context
	KeySigner      ports.KeySignerPort
	PrivKeys       []*inventory.AuthPrivateKey
	HasAgents      bool
	IdentitiesOnly bool
	AgentFirst     bool
	AllowedFPs     []inventory.KeyFingerprint
	FetchAgent     func() ([]AgentKeyEntry, error)
	OnDiag         func(level uint8, msg string)
}

// BuildNoReadFSPubkeySteps 处理无本地读权限路径（如 MCP 或仅注入 KeySignerPort/Agent 的测试桩）：
// 当 IdentitiesOnly=true 且无允许指纹时严格返回 0 枚 Agent 密钥（MCP 隔离铁律），并保持 AgentFirst 优先级顺序。
func BuildNoReadFSPubkeySteps(in NoReadFSPubkeyInput) ([]PubkeyStep, error) {
	var (
		signers         []ssh.Signer
		keySigners      []ssh.Signer
		seenFPs         = make(map[string]bool)
		allowedFPs      = slices.Clone(in.AllowedFPs)
		lastUnavailable error
	)
	allowedFPs, lastUnavailable, err := appendKeyPortSigners(in.Ctx, in.KeySigner, in.PrivKeys, &keySigners, make(map[string]bool), allowedFPs)
	if err != nil {
		return nil, err
	}
	if !in.AgentFirst {
		appendDedupSignerList(&signers, seenFPs, keySigners)
	}
	agentUnavail, err := appendNoReadFSAgentSigners(in, allowedFPs, &signers, seenFPs)
	if err != nil {
		return nil, err
	}
	if agentUnavail != nil {
		lastUnavailable = agentUnavail
	}
	if in.AgentFirst {
		appendDedupSignerList(&signers, seenFPs, keySigners)
	}
	if len(signers) == 0 {
		if lastUnavailable != nil {
			return nil, lastUnavailable
		}
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	return []PubkeyStep{{Method: ssh.PublicKeys(signers...)}}, nil
}

func appendDedupSignerList(dst *[]ssh.Signer, seen map[string]bool, src []ssh.Signer) {
	for _, s := range src {
		appendDedupSigner(dst, seen, s)
	}
}

func appendKeyPortSigners(
	ctx context.Context,
	keySigner ports.KeySignerPort,
	privKeys []*inventory.AuthPrivateKey,
	signers *[]ssh.Signer,
	seenFPs map[string]bool,
	allowedFPs []inventory.KeyFingerprint,
) ([]inventory.KeyFingerprint, error, error) {
	var lastUnavailable error
	for _, v := range privKeys {
		if keySigner == nil {
			lastUnavailable = domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonEitherMissingDep, domi18n.Str("first", "KeySignerPort"), domi18n.Str("second", "OperatorReadFS"))
			continue
		}
		ks, err := loadSignersFromKeyPort(ctx, keySigner, v)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
				lastUnavailable = err
				continue
			}
			return nil, nil, err
		}
		for _, s := range ks {
			if fp := FingerprintOfSSHKey(s.PublicKey()); fp.IsValid() {
				allowedFPs = append(allowedFPs, fp)
			}
			appendDedupSigner(signers, seenFPs, s)
		}
	}
	return allowedFPs, lastUnavailable, nil
}

func loadSignersFromKeyPort(ctx context.Context, keySigner ports.KeySignerPort, v *inventory.AuthPrivateKey) ([]ssh.Signer, error) {
	keys, err := keySigner.ListPublicKeys(ctx, v)
	if err != nil {
		return nil, err
	}
	return WrapPortSigners(keys, func(fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
		return keySigner.Sign(ctx, fp, algo, data)
	})
}

func appendNoReadFSAgentSigners(
	in NoReadFSPubkeyInput,
	allowedFPs []inventory.KeyFingerprint,
	signers *[]ssh.Signer,
	seenFPs map[string]bool,
) (error, error) {
	if !in.HasAgents {
		return nil, nil
	}
	if in.IdentitiesOnly && len(allowedFPs) == 0 {
		if in.OnDiag != nil {
			in.OnDiag(2, "IdentitiesOnly=yes with no ReadFS and empty allowed fingerprints: returning 0 agent keys")
		}
		return domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound), nil
	}
	entries, err := in.FetchAgent()
	if err != nil {
		if in.Ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
			return err, nil
		}
		return nil, err
	}
	for _, e := range FilterAgentEntries(entries, allowedFPs, in.IdentitiesOnly) {
		appendDedupSigner(signers, seenFPs, e.Signer)
	}
	return nil, nil
}

func appendDedupSigner(dst *[]ssh.Signer, seen map[string]bool, s ssh.Signer) {
	if s == nil || s.PublicKey() == nil {
		return
	}
	fp := FingerprintOfSSHKey(s.PublicKey())
	if fp.IsValid() && seen[fp.String()] {
		return
	}
	if fp.IsValid() {
		seen[fp.String()] = true
	}
	*dst = append(*dst, s)
}

// BuildAgentEntries 将 SSHAgentPort.ListAgentKeys 返回的公钥元数据包装为含主/底层指纹的 AgentKeyEntry 切片。
func BuildAgentEntries(keys []ports.PublicKeyInfo, signFn PortSignFunc) ([]AgentKeyEntry, error) {
	out := make([]AgentKeyEntry, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.WireBlob())
		if err != nil {
			return nil, domi18n.WrapS(ports.ErrSignerUnavailable, err, domi18n.KeyKeySignerParsePubKeyFailed)
		}
		entry := AgentKeyEntry{
			Pub:    pub,
			FP:     k.Fingerprint(),
			BaseFP: k.Fingerprint(),
			Signer: &portSignerAdapter{pub: pub, fp: k.Fingerprint(), sign: signFn},
		}
		if cert, isCert := pub.(*ssh.Certificate); isCert && cert.Key != nil {
			entry.IsCert = true
			entry.BaseFP = FingerprintOfSSHKey(cert.Key)
		}
		out = append(out, entry)
	}
	return out, nil
}

// FilterPublicKeyInfosByFingerprints 按允许指纹列表过滤 ports.PublicKeyInfo（同时支持证书指纹与底层 cert.Key 指纹）。
func FilterPublicKeyInfosByFingerprints(keys []ports.PublicKeyInfo, allowed []inventory.KeyFingerprint) ([]ports.PublicKeyInfo, error) {
	if len(allowed) == 0 || len(keys) == 0 {
		return nil, nil
	}
	out := make([]ports.PublicKeyInfo, 0, len(keys))
	for _, k := range keys {
		matched, err := matchesAllowedKeyInfo(k, allowed)
		if err != nil {
			return nil, err
		}
		if matched {
			out = append(out, k)
		}
	}
	return out, nil
}

func matchesAllowedKeyInfo(k ports.PublicKeyInfo, allowed []inventory.KeyFingerprint) (bool, error) {
	if slices.ContainsFunc(allowed, k.Fingerprint().Equal) {
		return true, nil
	}
	pub, err := ssh.ParsePublicKey(k.WireBlob())
	if err != nil {
		return false, domi18n.WrapS(ports.ErrSignerUnavailable, err, domi18n.KeyKeySignerParsePubKeyFailed)
	}
	cert, isCert := pub.(*ssh.Certificate)
	if !isCert || cert.Key == nil {
		return false, nil
	}
	return slices.ContainsFunc(allowed, FingerprintOfSSHKey(cert.Key).Equal), nil
}

// FilterAgentEntries 在 IdentitiesOnly 模式下按允许指纹集合筛选代理签名器条目。
func FilterAgentEntries(entries []AgentKeyEntry, allowed []inventory.KeyFingerprint, identitiesOnly bool) []AgentKeyEntry {
	if !identitiesOnly {
		return entries
	}
	if len(allowed) == 0 {
		return nil
	}
	out := make([]AgentKeyEntry, 0, len(entries))
	for _, e := range entries {
		if slices.ContainsFunc(allowed, e.FP.Equal) || slices.ContainsFunc(allowed, e.BaseFP.Equal) {
			out = append(out, e)
		}
	}
	return out
}

func (st *pubkeyPipelineState) loadAllCertificates() error {
	seenPaths := make(map[string]bool)
	if err := st.loadPrivKeyCerts(seenPaths); err != nil {
		return err
	}
	if err := st.loadTransportCerts(seenPaths); err != nil {
		return err
	}
	return st.loadTransportSidecarCerts(seenPaths)
}

func (st *pubkeyPipelineState) loadPrivKeyCerts(seenPaths map[string]bool) error {
	for _, v := range st.in.PrivKeys {
		for _, cp := range v.CertPaths() {
			if err := st.loadCertPath(cp.String(), seenPaths, false); err != nil {
				return err
			}
		}
		for _, kp := range v.KeyPaths().Slice() {
			if err := st.loadSidecarCertIfCandidate(kp.String(), seenPaths); err != nil {
				return err
			}
		}
	}
	return nil
}

func (st *pubkeyPipelineState) loadTransportCerts(seenPaths map[string]bool) error {
	if !st.in.TransportCertFiles.IsSet() {
		return nil
	}
	for _, entry := range st.in.TransportCertFiles.Items() {
		if err := st.loadCertPath(entry.String(), seenPaths, false); err != nil {
			return err
		}
	}
	return nil
}

func (st *pubkeyPipelineState) loadTransportSidecarCerts(seenPaths map[string]bool) error {
	if len(st.in.PrivKeys) > 0 || !st.in.TransportIdentityFiles.IsSet() {
		return nil
	}
	for _, entry := range st.in.TransportIdentityFiles.Items() {
		if err := st.loadSidecarCertIfCandidate(entry.String(), seenPaths); err != nil {
			return err
		}
	}
	return nil
}

func (st *pubkeyPipelineState) loadSidecarCertIfCandidate(raw string, seenPaths map[string]bool) error {
	probePath, ok := sidecarCertCandidate(raw)
	if !ok {
		return nil
	}
	return st.loadCertPath(probePath, seenPaths, true)
}

func sidecarCertCandidate(raw string) (string, bool) {
	if raw == "" || strings.HasSuffix(raw, "-cert.pub") {
		return "", false
	}
	if base, ok := strings.CutSuffix(raw, ".pub"); ok {
		return base + "-cert.pub", true
	}
	return raw + "-cert.pub", true
}

func (st *pubkeyPipelineState) loadCertPath(raw string, seen map[string]bool, autoDiscovered bool) error {
	srcPath, err := ResolveLocalFilePath(st.in.Env, st.in.TokenCtx, raw)
	if err != nil {
		if autoDiscovered {
			return nil
		}
		return err
	}
	key := srcPath.String()
	if seen[key] {
		return nil
	}
	seen[key] = true
	rawBytes, err := ReadBoundedFile(st.in.Ctx, st.in.ReadFS, srcPath, MaxCertFileBytes)
	if err != nil {
		if st.in.Ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadCertFailed, domi18n.BoundStr("target", raw))
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(rawBytes)
	if err != nil {
		return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseCertFailed, domi18n.BoundStr("target", raw))
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerInvalidCert, domi18n.BoundStr("path", raw))
	}
	st.certs = append(st.certs, cert)
	if fp := FingerprintOfSSHKey(cert.Key); fp.IsValid() {
		st.allowedFPs[fp.String()] = true
	}
	if autoDiscovered {
		st.emitDiag(3, fmt.Sprintf("auto-discovered SSH user certificate for key fingerprint %s", FingerprintOfSSHKey(cert.Key)))
	}
	return nil
}

func (st *pubkeyPipelineState) collectTransportIdentityFPs() error {
	for _, item := range st.in.TransportIdentityFiles.Items() {
		rawPath := item.String()
		srcPath, err := ResolveLocalFilePath(st.in.Env, st.in.TokenCtx, rawPath)
		if err != nil {
			return err
		}
		if strings.HasSuffix(rawPath, ".pub") {
			if err := st.processPubOnlyIdentity(rawPath, srcPath); err != nil {
				return err
			}
			continue
		}
		if sidecar, err := st.probeSidecarPubKey(rawPath); err != nil {
			return err
		} else if sidecar != nil {
			st.allowedFPs[FingerprintOfSSHKey(sidecar).String()] = true
			continue
		}
		if err := st.collectPrivateKeyFPOnly(rawPath, srcPath); err != nil {
			return err
		}
	}
	return nil
}

func (st *pubkeyPipelineState) collectPrivateKeyFPOnly(rawPath string, srcPath pathalg.LocalSourcePath) error {
	raw, err := ReadBoundedFile(st.in.Ctx, st.in.ReadFS, srcPath, MaxPrivateKeyFileBytes)
	if err != nil {
		if st.in.Ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", rawPath))
	}
	var res unboundKeyInspect
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var iErr error
			res, iErr = inspectUnboundKeyBytes(keyBytes)
			return iErr
		})
	})
	if err != nil {
		return err
	}
	if !res.needsPass && res.signer != nil {
		st.allowedFPs[FingerprintOfSSHKey(res.signer.PublicKey()).String()] = true
	} else if res.encryptedPub != nil {
		st.allowedFPs[FingerprintOfSSHKey(res.encryptedPub).String()] = true
	}
	return nil
}
