package keysigner

import (
	"context"
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func (k *KeySigner) ListPublicKeys(ctx context.Context, auth inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	if err := k.checkBase(ctx); err != nil {
		return nil, err
	}
	if auth == nil || !auth.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod"))
	}
	return k.listForAuth(ctx, auth)
}

func (k *KeySigner) listForAuth(ctx context.Context, auth inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		return k.listPrivateKeys(ctx, v)
	case *inventory.AuthAgent:
		return k.listAgentKeys(ctx, v)
	case *inventory.AuthComposite:
		return k.listCompositeKeys(ctx, v)
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive:
		return nil, nil
	default:
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func (k *KeySigner) listPrivateKeys(ctx context.Context, v *inventory.AuthPrivateKey) ([]ports.PublicKeyInfo, error) {
	if k.readFS == nil {
		if k.hasScopedKeyMode() {
			return k.listScopedPrivateKeys(ctx, v)
		}
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "OperatorReadFS"))
	}
	return k.listOperatorPrivateKeys(ctx, v)
}

func (k *KeySigner) listOperatorPrivateKeys(ctx context.Context, v *inventory.AuthPrivateKey) ([]ports.PublicKeyInfo, error) {
	tc := k.baseTokenContext()
	certs, err := LoadCertificates(ctx, k.readFS, k.env, tc, v.CertPaths())
	if err != nil {
		return nil, err
	}
	skipNotFound := v.Passphrase().IsNone()
	var rawSigners []ssh.Signer
	for _, kp := range v.KeyPaths().Slice() {
		signer, lErr := LoadPrivateKeyFile(ctx, k.readFS, k.vault, k.env, tc, kp, v.Passphrase())
		if lErr != nil {
			if skipNotFound && ctx.Err() == nil && errors.Is(lErr, ports.ErrNotFound) {
				continue
			}
			return nil, lErr
		}
		rawSigners = append(rawSigners, signer)
	}
	if len(rawSigners) == 0 {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	if err := VerifyPassphraseBindingLoaded(rawSigners, v.Passphrase()); err != nil {
		return nil, err
	}
	return k.registerAndExportLocalSigners(rawSigners, certs)
}

func (k *KeySigner) listAgentKeys(ctx context.Context, v *inventory.AuthAgent) ([]ports.PublicKeyInfo, error) {
	if k.agent == nil {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SSHAgentPort"))
	}
	allowedFPs := v.AllowedFingerprints()
	if v.IdentitiesOnly() && len(allowedFPs) == 0 {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	spec := v.Spec()
	keys, err := k.agent.ListAgentKeys(ctx, spec)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, domi18n.WrapSentinel(ports.ErrSignerUnavailable, err)
	}
	if v.IdentitiesOnly() {
		filtered, fErr := FilterPublicKeyInfosByFingerprints(keys, allowedFPs)
		if fErr != nil {
			return nil, fErr
		}
		keys = filtered
		if len(keys) == 0 {
			return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
		}
	}
	k.mu.Lock()
	for _, pk := range keys {
		if pk.IsValid() {
			k.agentKeys[pk.Fingerprint().String()] = agentKeyEntry{spec: spec}
		}
	}
	k.mu.Unlock()
	return keys, nil
}

func (k *KeySigner) listCompositeKeys(ctx context.Context, comp *inventory.AuthComposite) ([]ports.PublicKeyInfo, error) {
	var out []ports.PublicKeyInfo
	var lastUnavailable error
	for _, sub := range comp.Methods() {
		keys, err := k.listForAuth(ctx, sub)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
				lastUnavailable = err
				continue
			}
			return nil, err
		}
		out = append(out, keys...)
	}
	if len(out) == 0 && lastUnavailable != nil {
		return nil, lastUnavailable
	}
	return out, nil
}

func (k *KeySigner) Sign(ctx context.Context, key inventory.KeyFingerprint, algorithm string, data []byte) (ports.Signature, error) {
	var zero ports.Signature
	if err := k.checkBase(ctx); err != nil {
		return zero, err
	}
	if !key.IsValid() || len(data) == 0 {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "signing_input"))
	}
	fpKey := key.String()
	k.mu.RLock()
	signer, hasLocal := k.signers[fpKey]
	agEntry, hasAgent := k.agentKeys[fpKey]
	k.mu.RUnlock()
	if hasLocal {
		return k.signWithLocal(signer, algorithm, data)
	}
	if hasAgent && k.agent != nil {
		signFP := agEntry.signFP
		if !signFP.IsValid() {
			signFP = key
		}
		if agEntry.isCert && algorithm != "" {
			algorithm = underlyingCertSignAlgo(algorithm)
		}
		return k.agent.SignWithAgent(ctx, agEntry.spec, signFP, algorithm, data)
	}
	return zero, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNotFound, domi18n.BoundStr("fingerprint", fpKey))
}

func (k *KeySigner) signWithLocal(signer ssh.Signer, algorithm string, data []byte) (ports.Signature, error) {
	var zero ports.Signature
	rnd := k.randReader()
	if _, isCert := signer.PublicKey().(*ssh.Certificate); isCert && algorithm != "" {
		// x/crypto/ssh certSigner 将证书算法名原样传给底层签名器，须规范化为底层签名算法名。
		algorithm = underlyingCertSignAlgo(algorithm)
	}
	var (
		sig *ssh.Signature
		err error
	)
	if algSigner, ok := signer.(ssh.AlgorithmSigner); ok && algorithm != "" {
		sig, err = algSigner.SignWithAlgorithm(rnd, data, algorithm)
	} else {
		sig, err = signer.Sign(rnd, data)
	}
	if err != nil {
		return zero, domi18n.WrapS(ports.ErrSignerUnavailable, err, domi18n.KeyKeySignerSignFailed)
	}
	return ports.NewSignature(sig.Format, sig.Blob)
}

func underlyingCertSignAlgo(algorithm string) string {
	switch algorithm {
	case ssh.CertAlgoRSAv01:
		return ssh.KeyAlgoRSA
	case ssh.CertAlgoRSASHA256v01:
		return ssh.KeyAlgoRSASHA256
	case ssh.CertAlgoRSASHA512v01:
		return ssh.KeyAlgoRSASHA512
	case ssh.CertAlgoECDSA256v01:
		return ssh.KeyAlgoECDSA256
	case ssh.CertAlgoECDSA384v01:
		return ssh.KeyAlgoECDSA384
	case ssh.CertAlgoECDSA521v01:
		return ssh.KeyAlgoECDSA521
	case ssh.CertAlgoED25519v01:
		return ssh.KeyAlgoED25519
	case ssh.CertAlgoSKECDSA256v01:
		return ssh.KeyAlgoSKECDSA256
	case ssh.CertAlgoSKED25519v01:
		return ssh.KeyAlgoSKED25519
	default:
		return algorithm
	}
}

func (k *KeySigner) InspectPrivateKeyFingerprint(
	ctx context.Context,
	keyPath inventory.KeyPathSpec,
	passphrase algebraic.Option[secret.Ref],
) (inventory.KeyFingerprint, error) {
	var zero inventory.KeyFingerprint
	if err := k.checkBase(ctx); err != nil {
		return zero, err
	}
	if !keyPath.IsValid() {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "KeyPathSpec"))
	}
	passRef, hasPass := passphrase.Get()
	if hasPass && !passRef.IsValid() {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "passphrase_ref"))
	}
	if k.readFS == nil {
		if k.hasScopedKeyMode() {
			return k.inspectScopedPrivateKeyFingerprint(ctx, keyPath, passRef, hasPass)
		}
		return zero, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "OperatorReadFS"))
	}
	srcPath, err := ResolveLocalFilePath(k.env, k.baseTokenContext(), keyPath.String())
	if err != nil {
		return zero, err
	}
	raw, err := ReadBoundedFile(ctx, k.readFS, srcPath, MaxPrivateKeyFileBytes)
	if err != nil {
		return zero, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", keyPath.String()))
	}
	var fp inventory.KeyFingerprint
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			signer, pErr := k.parseInspectKeyBytes(ctx, keyBytes, passRef, hasPass)
			if pErr != nil {
				return pErr
			}
			fp = FingerprintOfSSHKey(signer.PublicKey())
			return nil
		})
	})
	if err != nil {
		return zero, err
	}
	if !fp.IsValid() {
		return zero, domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "key_fingerprint")))
	}
	return fp, nil
}

//xops:secretuse
func (k *KeySigner) parseInspectKeyBytes(ctx context.Context, keyBytes []byte, passRef secret.Ref, hasPass bool) (ssh.Signer, error) {
	if hasPass {
		if k.vault == nil {
			return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		return decryptKeyWithVaultRef(ctx, k.vault, keyBytes, passRef)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseKeyFailed)
	}
	return signer, nil
}

func (k *KeySigner) checkBase(ctx context.Context) error {
	if k == nil || !k.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "KeySigner"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	return ctx.Err()
}

func (k *KeySigner) registerSigner(fp inventory.KeyFingerprint, signer ssh.Signer) {
	if !fp.IsValid() || signer == nil {
		return
	}
	k.mu.Lock()
	k.signers[fp.String()] = signer
	k.mu.Unlock()
}

func (k *KeySigner) registerAgentKey(fp inventory.KeyFingerprint, entry agentKeyEntry) {
	if !fp.IsValid() {
		return
	}
	k.mu.Lock()
	k.agentKeys[fp.String()] = entry
	k.mu.Unlock()
}

func (k *KeySigner) inspectScopedPrivateKeyFingerprint(
	ctx context.Context,
	keyPath inventory.KeyPathSpec,
	passRef secret.Ref,
	hasPass bool,
) (inventory.KeyFingerprint, error) {
	var zero, fp inventory.KeyFingerprint
	entry, limits, err := k.resolveAllowedPrivateKeyEntry(ctx, k.baseTokenContext(), keyPath.String())
	if err != nil {
		return zero, err
	}
	readErr := osfs.ReadVerifiedPrivateFile(k.scopedFS, entry.rootDir, entry.fileName, limits, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			signer, pErr := k.parseInspectKeyBytes(ctx, keyBytes, passRef, hasPass)
			if pErr != nil {
				return pErr
			}
			fp = FingerprintOfSSHKey(signer.PublicKey())
			return nil
		})
	})
	if err := wrapScopedPrivateKeyErr(ctx, keyPath.String(), readErr); err != nil {
		return zero, err
	}
	if !fp.IsValid() {
		return zero, domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "key_fingerprint")))
	}
	return fp, nil
}

func (k *KeySigner) randReader() io.Reader {
	if k.entropy != nil {
		return k.entropy
	}
	return rand.Reader
}

func (k *KeySigner) baseTokenContext() option.TokenContext {
	var tc option.TokenContext
	if k.env != nil {
		if id, err := k.env.LookupLocalIdentity(); err == nil {
			tc = id.ApplyToTokenContext(tc)
		}
	}
	return tc
}
