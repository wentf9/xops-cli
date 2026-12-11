package keysigner

import (
	"context"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type PassphraseStager interface {
	//xops:syncclosure
	//xops:borrowed
	StagePassphrase(
		keyPath string,
		fp inventory.KeyFingerprint,
		//xops:borrowed
		passBox *secret.SecretBox,
	)
}

type VerifiedKeyObserver interface {
	RecordSignedKeyPath(keyPath string, fp inventory.KeyFingerprint)
}

// wrapObservedSigner 包装签名回调并精确保留底层 AlgorithmSigner/MultiAlgorithmSigner 接口集，防 RSA SHA-2 降级。
func wrapObservedSigner(s ssh.Signer, keyPath string, fp inventory.KeyFingerprint, obs VerifiedKeyObserver) ssh.Signer {
	if s == nil || obs == nil {
		return s
	}
	base := observedSigner{inner: s, keyPath: keyPath, fp: fp, obs: obs}
	if ms, ok := s.(ssh.MultiAlgorithmSigner); ok {
		return observedMultiAlgoSigner{
			observedAlgoSigner: observedAlgoSigner{observedSigner: base, algoInner: ms},
			multiInner:         ms,
		}
	}
	if as, ok := s.(ssh.AlgorithmSigner); ok {
		return observedAlgoSigner{observedSigner: base, algoInner: as}
	}
	return base
}

type observedSigner struct {
	inner   ssh.Signer
	keyPath string
	fp      inventory.KeyFingerprint
	obs     VerifiedKeyObserver
}

func (s observedSigner) PublicKey() ssh.PublicKey { return s.inner.PublicKey() }

func (s observedSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.inner.Sign(rand, data)
	if err == nil {
		s.obs.RecordSignedKeyPath(s.keyPath, s.fp)
	}
	return sig, err
}

type observedAlgoSigner struct {
	observedSigner
	algoInner ssh.AlgorithmSigner
}

func (s observedAlgoSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	sig, err := s.algoInner.SignWithAlgorithm(rand, data, algorithm)
	if err == nil {
		s.obs.RecordSignedKeyPath(s.keyPath, s.fp)
	}
	return sig, err
}

type observedMultiAlgoSigner struct {
	observedAlgoSigner
	multiInner ssh.MultiAlgorithmSigner
}

func (s observedMultiAlgoSigner) Algorithms() []string { return s.multiInner.Algorithms() }

// decryptPromptMeta 打包非密文参数，避免混入 //xops:secretuse 明文参数槽位。
type decryptPromptMeta struct {
	displayPath   string
	expectedPubFP algebraic.Option[inventory.KeyFingerprint]
	req           ports.SecretPromptRequest
	maxAttempts   int
	stager        PassphraseStager
}

func stageVerifiedPassphrase(
	meta decryptPromptMeta,
	decrypted ssh.Signer,
	decErr error,
	//xops:borrowed
	passBox *secret.SecretBox,
) {
	if meta.stager == nil || decErr != nil || decrypted == nil {
		return
	}
	gotFP := FingerprintOfSSHKey(decrypted.PublicKey())
	if !gotFP.IsValid() {
		return
	}
	if expectedFP, hasExpected := meta.expectedPubFP.Get(); hasExpected && expectedFP.IsValid() && !gotFP.Equal(expectedFP) {
		return
	}
	meta.stager.StagePassphrase(meta.displayPath, gotFP, passBox)
}

func buildLazyPassphrasePrompt(displayPath, subject string) (ports.SecretPromptRequest, error) {
	boundedPath := boundPromptTail(displayPath, maxPassphraseDisplayPathBytes)
	titleMsg := domi18n.NewMessage(domi18n.KeyInteractKeyPassphraseTitle)
	bodyMsg := domi18n.NewMessage(domi18n.KeyInteractKeyPassphraseBody, domi18n.BoundStr("path", boundedPath))
	rawSubject := subject
	if strings.TrimSpace(rawSubject) == "" {
		rawSubject = displayPath
	}
	boundedSubject := boundPromptTail(rawSubject, maxPassphraseSubjectBytes)
	return ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      boundedSubject,
		AllowEmpty:   false,
		AllowAskpass: true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}

func boundPromptTail(raw string, maxBytes int) string {
	clean := strings.TrimSpace(security.SanitizePromptText(raw))
	if maxBytes <= 0 || len(clean) <= maxBytes {
		return clean
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return domi18n.BoundDisplayText(clean, maxBytes)
	}
	start := len(clean) - (maxBytes - len(ellipsis))
	for start < len(clean) && !utf8.RuneStart(clean[start]) {
		start++
	}
	return ellipsis + clean[start:]
}

func wrapKeyReadErr(ctx context.Context, err error, displayPath string) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", displayPath))
}

func isHardReadErr(err error) bool {
	return errors.Is(err, ports.ErrSymlinkRejected) || errors.Is(err, ports.ErrLimitExceeded)
}
