package keysigner

import (
	"context"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func (k *KeySigner) loadScopedCertificates(ctx context.Context, tc option.TokenContext, certPaths []inventory.CertPathSpec, keyPaths []inventory.KeyPathSpec) ([]*ssh.Certificate, error) {
	seen := make(map[string]bool, len(certPaths)+len(keyPaths))
	var certs []*ssh.Certificate
	for _, cp := range certPaths {
		cert, ok, err := k.loadSingleScopedCert(ctx, tc, cp.String(), false, seen)
		if err != nil {
			return nil, err
		}
		if ok {
			certs = append(certs, cert)
		}
	}
	for _, kp := range keyPaths {
		sidecar, ok := sidecarCertCandidate(kp.String())
		if !ok {
			continue
		}
		cert, found, err := k.loadSingleScopedCert(ctx, tc, sidecar, true, seen)
		if err != nil {
			return nil, err
		}
		if found {
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

func (k *KeySigner) loadSingleScopedCert(ctx context.Context, tc option.TokenContext, rawPath string, autoDiscovered bool, seen map[string]bool) (*ssh.Certificate, bool, error) {
	if seen[rawPath] {
		return nil, false, nil
	}
	seen[rawPath] = true
	raw, found, err := k.readScopedPublicBytes(ctx, tc, rawPath, autoDiscovered, domi18n.KeyKeySignerReadCertFailed)
	if err != nil || !found {
		return nil, false, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, false, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseCertFailed, domi18n.BoundStr("target", rawPath))
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerInvalidCert, domi18n.BoundStr("path", rawPath))
	}
	return cert, true, nil
}

func (k *KeySigner) listScopedPrivateKeys(ctx context.Context, v *inventory.AuthPrivateKey) ([]ports.PublicKeyInfo, error) {
	tc := k.baseTokenContext()
	certs, err := k.loadScopedCertificates(ctx, tc, v.CertPaths(), v.KeyPaths().Slice())
	if err != nil {
		return nil, err
	}
	if v.Passphrase().IsSome() {
		return k.listScopedVaultBoundKeys(ctx, tc, v, certs)
	}
	return k.listScopedUnboundKeys(ctx, tc, v, certs)
}

func (k *KeySigner) listScopedVaultBoundKeys(ctx context.Context, tc option.TokenContext, v *inventory.AuthPrivateKey, certs []*ssh.Certificate) ([]ports.PublicKeyInfo, error) {
	rawSigners := make([]ssh.Signer, 0, len(v.KeyPaths().Slice()))
	for _, kp := range v.KeyPaths().Slice() {
		entry, limits, err := k.resolveAllowedPrivateKeyEntry(ctx, tc, kp.String())
		if err != nil {
			return nil, err
		}
		var signer ssh.Signer
		readErr := osfs.ReadVerifiedPrivateFile(k.scopedFS, entry.rootDir, entry.fileName, limits, func(keyBox *secret.SecretBox) error {
			return keyBox.Use(func(keyBytes []byte) error {
				var pErr error
				signer, pErr = ParsePrivateKeyBytes(ctx, k.vault, keyBytes, v.Passphrase())
				return pErr
			})
		})
		if err := wrapScopedPrivateKeyErr(ctx, kp.String(), readErr); err != nil {
			return nil, err
		}
		rawSigners = append(rawSigners, signer)
	}
	if err := VerifyPassphraseBindingLoaded(rawSigners, v.Passphrase()); err != nil {
		return nil, err
	}
	return k.registerAndExportLocalSigners(rawSigners, certs)
}

type scopedUnboundAcc struct {
	out             []ports.PublicKeyInfo
	seenFPs         map[string]bool
	rawSigners      []ssh.Signer
	agentKeys       []ports.PublicKeyInfo
	agentLoaded     bool
	lastUnavailable error
}

func (k *KeySigner) listScopedUnboundKeys(ctx context.Context, tc option.TokenContext, v *inventory.AuthPrivateKey, certs []*ssh.Certificate) ([]ports.PublicKeyInfo, error) {
	acc := &scopedUnboundAcc{seenFPs: make(map[string]bool)}
	for _, kp := range v.KeyPaths().Slice() {
		if err := k.processScopedUnboundPath(ctx, tc, kp.String(), certs, acc); err != nil {
			return nil, err
		}
	}
	localInfos, err := k.registerAndExportLocalSigners(acc.rawSigners, certs)
	if err != nil {
		return nil, err
	}
	acc.out = appendUniquePubInfos(acc.out, acc.seenFPs, localInfos)
	if len(acc.out) > 0 {
		return acc.out, nil
	}
	if acc.lastUnavailable != nil {
		return nil, acc.lastUnavailable
	}
	return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
}

func (k *KeySigner) processScopedUnboundPath(ctx context.Context, tc option.TokenContext, rawPath string, certs []*ssh.Certificate, acc *scopedUnboundAcc) error {
	if strings.HasSuffix(rawPath, ".pub") {
		matched, err := k.matchScopedPubOnlyInAgent(ctx, tc, rawPath, certs, acc)
		if err != nil {
			return err
		}
		acc.out = appendUniquePubInfos(acc.out, acc.seenFPs, matched)
		return nil
	}
	res, found, err := k.inspectScopedUnboundFile(ctx, tc, rawPath)
	if err != nil || !found {
		return err
	}
	if !res.needsPass {
		acc.rawSigners = append(acc.rawSigners, res.signer)
		return nil
	}
	return k.matchEncryptedKeyInAgent(ctx, tc, rawPath, res.encryptedPub, certs, acc)
}

func (k *KeySigner) inspectScopedUnboundFile(ctx context.Context, tc option.TokenContext, rawPath string) (unboundKeyInspect, bool, error) {
	entry, limits, err := k.resolveAllowedPrivateKeyEntry(ctx, tc, rawPath)
	if err != nil {
		return unboundKeyInspect{}, false, err
	}
	var res unboundKeyInspect
	readErr := osfs.ReadVerifiedPrivateFile(k.scopedFS, entry.rootDir, entry.fileName, limits, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var iErr error
			res, iErr = inspectUnboundKeyBytes(keyBytes)
			return iErr
		})
	})
	if err := wrapScopedPrivateKeyErr(ctx, rawPath, readErr); err != nil {
		if ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return unboundKeyInspect{}, false, nil
		}
		return unboundKeyInspect{}, false, err
	}
	return res, true, nil
}

func (k *KeySigner) matchEncryptedKeyInAgent(ctx context.Context, tc option.TokenContext, rawPath string, pub ssh.PublicKey, certs []*ssh.Certificate, acc *scopedUnboundAcc) error {
	if pub == nil {
		var pErr error
		if pub, pErr = k.probeScopedSidecarPub(ctx, tc, rawPath); pErr != nil {
			return pErr
		}
	}
	matched, err := k.matchPubInAgent(ctx, pub, certs, acc)
	if err != nil {
		return err
	}
	if len(matched) > 0 {
		acc.out = appendUniquePubInfos(acc.out, acc.seenFPs, matched)
		return nil
	}
	acc.lastUnavailable = domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyKeySignerPassphraseReq)
	return nil
}

func (k *KeySigner) loadScopedAgentOnce(ctx context.Context, acc *scopedUnboundAcc) ([]ports.PublicKeyInfo, error) {
	if acc.agentLoaded || k.agent == nil {
		return acc.agentKeys, nil
	}
	acc.agentLoaded = true
	keys, err := k.agent.ListAgentKeys(ctx, algebraic.None[inventory.AgentSpec]())
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, nil
	}
	acc.agentKeys = keys
	return acc.agentKeys, nil
}

func (k *KeySigner) registerAndExportLocalSigners(rawSigners []ssh.Signer, certs []*ssh.Certificate) ([]ports.PublicKeyInfo, error) {
	out := make([]ports.PublicKeyInfo, 0, len(rawSigners))
	for _, signer := range rawSigners {
		attached := AttachMatchingCert(signer, certs)
		pubInfo, err := PublicKeyInfoFromSSH(attached.PublicKey())
		if err != nil {
			return nil, err
		}
		k.registerSigner(pubInfo.Fingerprint(), attached)
		out = append(out, pubInfo)
	}
	return out, nil
}

func (k *KeySigner) probeScopedSidecarPub(ctx context.Context, tc option.TokenContext, rawKeyPath string) (ssh.PublicKey, error) {
	raw, found, err := k.readScopedPublicBytes(ctx, tc, rawKeyPath+".pub", true, domi18n.KeyKeySignerReadPubKeyFailed)
	if err != nil || !found {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParsePubKeyFailed)
	}
	if cert, isCert := pub.(*ssh.Certificate); isCert && cert.Key != nil {
		return cert.Key, nil
	}
	return pub, nil
}

func (k *KeySigner) matchScopedPubOnlyInAgent(ctx context.Context, tc option.TokenContext, rawPath string, certs []*ssh.Certificate, acc *scopedUnboundAcc) ([]ports.PublicKeyInfo, error) {
	raw, found, err := k.readScopedPublicBytes(ctx, tc, rawPath, false, domi18n.KeyKeySignerReadPubKeyFailed)
	if err != nil || !found {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParsePubKeyFailed)
	}
	if cert, isCert := pub.(*ssh.Certificate); isCert && cert.Key != nil {
		certs = append(certs, cert)
		pub = cert.Key
	}
	return k.matchPubInAgent(ctx, pub, certs, acc)
}

func (k *KeySigner) matchPubInAgent(ctx context.Context, pub ssh.PublicKey, certs []*ssh.Certificate, acc *scopedUnboundAcc) ([]ports.PublicKeyInfo, error) {
	baseFP := FingerprintOfSSHKey(pub)
	if !baseFP.IsValid() || k.agent == nil {
		return nil, nil
	}
	keys, err := k.loadScopedAgentOnce(ctx, acc)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	matched, err := FilterPublicKeyInfosByFingerprints(keys, []inventory.KeyFingerprint{baseFP})
	if err != nil || len(matched) == 0 {
		return nil, err
	}
	var out []ports.PublicKeyInfo
	if slices.ContainsFunc(matched, func(pk ports.PublicKeyInfo) bool { return pk.Fingerprint().Equal(baseFP) }) {
		if out, err = k.registerAgentDiskCerts(out, baseFP, certs); err != nil {
			return nil, err
		}
	}
	for _, pk := range matched {
		k.registerAgentKey(pk.Fingerprint(), agentKeyEntry{})
		out = append(out, pk)
	}
	return out, nil
}

func (k *KeySigner) registerAgentDiskCerts(dst []ports.PublicKeyInfo, baseFP inventory.KeyFingerprint, certs []*ssh.Certificate) ([]ports.PublicKeyInfo, error) {
	for _, cert := range certs {
		if cert == nil || cert.Key == nil || !FingerprintOfSSHKey(cert.Key).Equal(baseFP) {
			continue
		}
		cInfo, err := PublicKeyInfoFromSSH(cert)
		if err != nil {
			return nil, err
		}
		k.registerAgentKey(cInfo.Fingerprint(), agentKeyEntry{signFP: baseFP, isCert: true})
		dst = append(dst, cInfo)
	}
	return dst, nil
}

func appendUniquePubInfos(dst []ports.PublicKeyInfo, seen map[string]bool, src []ports.PublicKeyInfo) []ports.PublicKeyInfo {
	for _, pk := range src {
		if !pk.IsValid() || seen[pk.Fingerprint().String()] {
			continue
		}
		seen[pk.Fingerprint().String()] = true
		dst = append(dst, pk)
	}
	return dst
}
