package keysigner

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func PublicKeyInfoFromSSH(key ssh.PublicKey) (ports.PublicKeyInfo, error) {
	if key == nil {
		var zero ports.PublicKeyInfo
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "public_key"))
	}
	blob := key.Marshal()
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256(blob))
	return ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   key.Type(),
		Fingerprint: fp,
		WireBlob:    blob,
	})
}

func FingerprintOfSSHKey(key ssh.PublicKey) inventory.KeyFingerprint {
	if key == nil {
		var zero inventory.KeyFingerprint
		return zero
	}
	return inventory.KeyFingerprintFromSHA256(sha256.Sum256(key.Marshal()))
}

func LoadPrivateKeyFile(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	vault ports.SecretVault,
	env ports.EnvPort,
	tokenCtx option.TokenContext,
	kp inventory.KeyPathSpec,
	passOpt algebraic.Option[inventory.KeyPassphraseBinding],
) (ssh.Signer, error) {
	if readFS == nil {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "OperatorReadFS"))
	}
	srcPath, err := ResolveLocalFilePath(env, tokenCtx, kp.String())
	if err != nil {
		return nil, err
	}
	raw, err := ReadBoundedFile(ctx, readFS, srcPath, MaxPrivateKeyFileBytes)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", kp.String()))
	}
	var signer ssh.Signer
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var pErr error
			signer, pErr = ParsePrivateKeyBytes(ctx, vault, keyBytes, passOpt)
			return pErr
		})
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}

//xops:secretuse
func ParsePrivateKeyBytes(
	ctx context.Context,
	vault ports.SecretVault,
	keyBytes []byte,
	passOpt algebraic.Option[inventory.KeyPassphraseBinding],
) (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		return s, nil
	}
	var missingErr *ssh.PassphraseMissingError
	if !errors.As(err, &missingErr) {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseKeyFailed)
	}
	binding, hasPass := passOpt.Get()
	if !hasPass || vault == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerPassphraseReq)
	}
	if missingErr.PublicKey != nil && !FingerprintOfSSHKey(missingErr.PublicKey).Equal(binding.KeyFingerprint()) {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerFPMismatch)
	}
	decrypted, err := decryptKeyWithVaultRef(ctx, vault, keyBytes, binding.PassphraseRef())
	if err != nil {
		return nil, err
	}
	if !FingerprintOfSSHKey(decrypted.PublicKey()).Equal(binding.KeyFingerprint()) {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerFPMismatch)
	}
	return decrypted, nil
}

func VerifyPassphraseBindingLoaded(rawSigners []ssh.Signer, passOpt algebraic.Option[inventory.KeyPassphraseBinding]) error {
	binding, hasPass := passOpt.Get()
	if !hasPass {
		return nil
	}
	for _, s := range rawSigners {
		if s != nil && FingerprintOfSSHKey(s.PublicKey()).Equal(binding.KeyFingerprint()) {
			return nil
		}
	}
	return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerFPMismatch)
}

//xops:secretuse
func decryptKeyWithVaultRef(ctx context.Context, vault ports.SecretVault, keyBytes []byte, ref secret.Ref) (ssh.Signer, error) {
	var decrypted ssh.Signer
	vErr := vault.WithSecret(ctx, ref, func(passBox *secret.SecretBox) error {
		return passBox.Use(func(passBytes []byte) error {
			var decErr error
			decrypted, decErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
			return decErr
		})
	})
	if vErr != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, vErr, domi18n.KeyKeySignerDecryptKeyFailed)
	}
	return decrypted, nil
}

// LoadCertificates 加载本地用户证书，按 OpenSSH 惯例静默跳过缺失文件。
func LoadCertificates(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	env ports.EnvPort,
	tokenCtx option.TokenContext,
	certPaths []inventory.CertPathSpec,
) ([]*ssh.Certificate, error) {
	if len(certPaths) == 0 || readFS == nil {
		return nil, nil
	}
	out := make([]*ssh.Certificate, 0, len(certPaths))
	for _, cp := range certPaths {
		srcPath, err := ResolveLocalFilePath(env, tokenCtx, cp.String())
		if err != nil {
			return nil, err
		}
		raw, err := ReadBoundedFile(ctx, readFS, srcPath, MaxCertFileBytes)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
				continue
			}
			return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadCertFailed, domi18n.BoundStr("target", cp.String()))
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
		if err != nil {
			return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseCertFailed, domi18n.BoundStr("target", cp.String()))
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerInvalidCert, domi18n.BoundStr("path", cp.String()))
		}
		out = append(out, cert)
	}
	return out, nil
}

func AttachMatchingCert(signer ssh.Signer, certs []*ssh.Certificate) ssh.Signer {
	fp := FingerprintOfSSHKey(signer.PublicKey())
	for _, cert := range certs {
		if FingerprintOfSSHKey(cert.Key).Equal(fp) {
			if wrapped, err := ssh.NewCertSigner(cert, signer); err == nil {
				return wrapped
			}
		}
	}
	return signer
}

func ReadBoundedFile(ctx context.Context, readFS ports.OperatorReadFS, path pathalg.LocalSourcePath, maxBytes int64) ([]byte, error) {
	var data []byte
	err := readFS.WithOperatorRead(ctx, path, pathalg.SymlinkFollowOperatorSource, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return ports.ErrLimitExceeded
		}
		lr := io.Reader(r)
		if maxBytes < math.MaxInt64 {
			lr = io.LimitReader(r, maxBytes+1)
		}
		var rErr error
		data, rErr = io.ReadAll(lr)
		if rErr != nil {
			clear(data)
			data = nil
			return rErr
		}
		if int64(len(data)) > maxBytes {
			clear(data)
			data = nil
			return ports.ErrLimitExceeded
		}
		return nil
	})
	return data, err
}

func ResolveLocalFilePath(env ports.EnvPort, tokenCtx option.TokenContext, raw string) (pathalg.LocalSourcePath, error) {
	var zero pathalg.LocalSourcePath
	expanded := raw
	if strings.ContainsRune(expanded, '%') {
		out, err := option.ExpandPathTokens(expanded, tokenCtx)
		if err != nil {
			return zero, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		expanded = out
	}
	if strings.Contains(expanded, "${") {
		out, err := expandPathEnvBraces(expanded, env, raw)
		if err != nil {
			return zero, err
		}
		expanded = out
	}
	if strings.HasPrefix(expanded, "~/") || strings.HasPrefix(expanded, `~\`) {
		if env == nil {
			return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
		}
		id, err := env.LookupLocalIdentity()
		if err != nil {
			return zero, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyKeySignerResolveHomeFailed)
		}
		expanded = strings.TrimRight(id.HomeDir(), `/\`) + "/" + expanded[2:]
	}
	return pathalg.ParseLocalSourcePath(expanded)
}

func expandPathEnvBraces(current string, env ports.EnvPort, raw string) (string, error) {
	if env == nil {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMissingDep, domi18n.Str("component", "EnvPort"))
	}
	var b strings.Builder
	b.Grow(len(current) + 16)
	for i := 0; i < len(current); {
		idx := strings.Index(current[i:], "${")
		if idx < 0 {
			b.WriteString(current[i:])
			break
		}
		b.WriteString(current[i : i+idx])
		nameStart := i + idx + 2
		end := strings.IndexByte(current[nameStart:], '}')
		if end <= 0 {
			return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		name := current[nameStart : nameStart+end]
		val, ok := env.LookupEnv(name)
		if !ok || val == "" {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, ports.ErrNotFound, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		b.WriteString(val)
		i = nameStart + end + 1
	}
	out := b.String()
	if strings.Contains(out, "${") {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
	}
	return out, nil
}

type PortSignFunc func(fp inventory.KeyFingerprint, algorithm string, data []byte) (ports.Signature, error)

type portSignerAdapter struct {
	pub  ssh.PublicKey
	fp   inventory.KeyFingerprint
	sign PortSignFunc
}

func WrapPortSigners(keys []ports.PublicKeyInfo, signFn PortSignFunc) ([]ssh.Signer, error) {
	out := make([]ssh.Signer, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.WireBlob())
		if err != nil {
			return nil, domi18n.WrapS(ports.ErrSignerUnavailable, err, domi18n.KeyKeySignerParsePubKeyFailed)
		}
		out = append(out, &portSignerAdapter{pub: pub, fp: k.Fingerprint(), sign: signFn})
	}
	if len(out) == 0 {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	return out, nil
}

func (s *portSignerAdapter) PublicKey() ssh.PublicKey { return s.pub }

func (s *portSignerAdapter) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(nil, data, s.pub.Type())
}

func (s *portSignerAdapter) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm == "" {
		algorithm = s.pub.Type()
	}
	sig, err := s.sign(s.fp, algorithm, data)
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: sig.Format(), Blob: sig.Blob()}, nil
}
