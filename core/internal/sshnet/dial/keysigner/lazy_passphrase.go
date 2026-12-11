package keysigner

import (
	"context"
	"errors"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultLazyPassphraseRetries  = 3
	maxPassphraseSubjectBytes     = ports.MaxPromptSubjectBytes
	maxPassphraseDisplayPathBytes = 384
)

type LazyPassphraseConfig struct {
	Ctx              context.Context
	PubKey           ssh.PublicKey
	AdvertisedPubFP  inventory.KeyFingerprint
	KeyPath          pathalg.LocalSourcePath
	DisplayPath      string
	Subject          string
	ReadFS           ports.OperatorReadFS
	Interaction      ports.InteractionPort
	PauseDeadline    func() func()
	MaxAttempts      int
	OnDiag           func(level uint8, msg string)
	PassphraseStager PassphraseStager
}

//xops:opaque
//xops:failclosed
type LazyPassphraseSigner struct {
	ctx              context.Context
	pubKey           ssh.PublicKey
	advertisedPubFP  inventory.KeyFingerprint
	keyPath          pathalg.LocalSourcePath
	displayPath      string
	subject          string
	readFS           ports.OperatorReadFS
	interaction      ports.InteractionPort
	pauseDeadline    func() func()
	maxAttempts      int
	onDiag           func(level uint8, msg string)
	passphraseStager PassphraseStager

	mu      sync.Mutex
	hardErr error
	valid   bool
}

var (
	_ ssh.AlgorithmSigner      = (*LazyPassphraseSigner)(nil)
	_ ssh.MultiAlgorithmSigner = (*LazyPassphraseSigner)(nil)
)

func NewLazyPassphraseSigner(cfg LazyPassphraseConfig) (*LazyPassphraseSigner, error) {
	if cfg.Ctx == nil || cfg.PubKey == nil || !cfg.AdvertisedPubFP.IsValid() || !cfg.KeyPath.IsValid() || cfg.ReadFS == nil || cfg.Interaction == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "lazy_passphrase_signer"))
	}
	attempts := cfg.MaxAttempts
	if attempts <= 0 {
		attempts = DefaultLazyPassphraseRetries
	}
	display := cfg.DisplayPath
	if display == "" {
		display = cfg.KeyPath.String()
	}
	return &LazyPassphraseSigner{
		ctx:              cfg.Ctx,
		pubKey:           cfg.PubKey,
		advertisedPubFP:  cfg.AdvertisedPubFP,
		keyPath:          cfg.KeyPath,
		displayPath:      display,
		subject:          cfg.Subject,
		readFS:           cfg.ReadFS,
		interaction:      cfg.Interaction,
		pauseDeadline:    cfg.PauseDeadline,
		maxAttempts:      attempts,
		onDiag:           cfg.OnDiag,
		passphraseStager: cfg.PassphraseStager,
		valid:            true,
	}, nil
}

func (s *LazyPassphraseSigner) PublicKey() ssh.PublicKey {
	if s == nil || !s.valid {
		return nil
	}
	return s.pubKey
}

func (s *LazyPassphraseSigner) Algorithms() []string {
	if s == nil || !s.valid || s.pubKey == nil {
		return nil
	}
	base := underlyingCertSignAlgo(s.pubKey.Type())
	if base == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}
	}
	return []string{base}
}

func (s *LazyPassphraseSigner) HardErr() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hardErr
}

func (s *LazyPassphraseSigner) setHardErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.hardErr == nil {
		s.hardErr = err
	}
	s.mu.Unlock()
}

func (s *LazyPassphraseSigner) emitDiag(level uint8, msg string) {
	if s != nil && s.onDiag != nil {
		s.onDiag(level, msg)
	}
}

func (s *LazyPassphraseSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if s == nil || !s.valid || s.pubKey == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "LazyPassphraseSigner"))
	}
	return s.SignWithAlgorithm(rand, data, underlyingCertSignAlgo(s.pubKey.Type()))
}

func (s *LazyPassphraseSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if s == nil || !s.valid {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "LazyPassphraseSigner"))
	}
	if err := s.ctx.Err(); err != nil {
		s.setHardErr(err)
		return nil, err
	}
	defer callPauseDeadline(s.pauseDeadline)()
	s.emitDiag(3, "prompting passphrase on PK_OK for encrypted private key")
	signer, err := readAndDecryptInteractive(s.ctx, s.readFS, s.keyPath, s.displayPath, s.subject, algebraic.Some(s.advertisedPubFP), s.interaction, s.maxAttempts, s.passphraseStager)
	if err != nil {
		cause, isHard := unwrapHardAuthErr(err)
		if isHard || s.ctx.Err() != nil {
			s.setHardErr(cause)
			if s.ctx.Err() == nil {
				s.emitDiag(1, "aborted lazy key signing: hard security verification failed")
			}
		}
		return nil, cause
	}
	if !FingerprintOfSSHKey(signer.PublicKey()).Equal(s.advertisedPubFP) {
		toctouErr := domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerTOCTOUMismatch)
		s.setHardErr(toctouErr)
		s.emitDiag(1, "aborted lazy key signing: public key fingerprint changed between probe and sign (TOCTOU)")
		return nil, toctouErr
	}
	return signWithUnderlyingAlgo(signer, rand, data, algorithm)
}

func callPauseDeadline(fn func() func()) func() {
	if fn != nil {
		if resume := fn(); resume != nil {
			return resume
		}
	}
	return func() {}
}

func signWithUnderlyingAlgo(signer ssh.Signer, rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	normAlgo := underlyingCertSignAlgo(algorithm)
	if algSigner, ok := signer.(ssh.AlgorithmSigner); ok && normAlgo != "" {
		return algSigner.SignWithAlgorithm(rand, data, normAlgo)
	}
	return signer.Sign(rand, data)
}

type hardAuthError struct {
	err error
}

func (e *hardAuthError) Error() string                      { return e.err.Error() }
func (e *hardAuthError) Unwrap() error                      { return e.err }
func (e *hardAuthError) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{Cause: e.err} }

func wrapHardAuthErr(err error) error {
	if err == nil {
		return nil
	}
	var existing *hardAuthError
	if errors.As(err, &existing) {
		return err
	}
	return &hardAuthError{err: err}
}

func unwrapHardAuthErr(err error) (error, bool) {
	var hard *hardAuthError
	if errors.As(err, &hard) {
		return hard.err, true
	}
	return err, false
}

func readAndDecryptInteractive(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	keyPath pathalg.LocalSourcePath,
	displayPath, subject string,
	expectedPubFP algebraic.Option[inventory.KeyFingerprint],
	interaction ports.InteractionPort,
	maxAttempts int,
	stager PassphraseStager,
) (ssh.Signer, error) {
	raw, err := ReadBoundedFile(ctx, readFS, keyPath, MaxPrivateKeyFileBytes)
	if err != nil {
		wrapped := wrapKeyReadErr(ctx, err, displayPath)
		if ctx.Err() != nil || isHardReadErr(err) {
			return nil, wrapHardAuthErr(wrapped)
		}
		return nil, wrapped
	}
	var signer ssh.Signer
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var pErr error
			signer, pErr = parseOrVerifyEncryptedHeader(keyBytes, expectedPubFP)
			if pErr != nil || signer != nil {
				return pErr
			}
			promptReq, pErr := buildLazyPassphrasePrompt(displayPath, subject)
			if pErr != nil {
				return domi18n.WrapSentinel(ports.ErrAuthFailed, pErr)
			}
			meta := decryptPromptMeta{
				displayPath:   displayPath,
				expectedPubFP: expectedPubFP,
				req:           promptReq,
				maxAttempts:   maxAttempts,
				stager:        stager,
			}
			signer, pErr = promptDecryptKeyBytes(ctx, keyBytes, interaction, meta)
			return pErr
		})
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, wrapHardAuthErr(err)
		}
		return nil, err
	}
	return signer, nil
}

type LegacyPEMConfig struct {
	Ctx              context.Context
	KeyPath          pathalg.LocalSourcePath
	DisplayPath      string
	Subject          string
	Certs            []*ssh.Certificate
	ReadFS           ports.OperatorReadFS
	Interaction      ports.InteractionPort
	PauseDeadline    func() func()
	MaxAttempts      int
	OnDiag           func(level uint8, msg string)
	PassphraseStager PassphraseStager
}

//xops:opaque
//xops:failclosed
type LegacyPEMLoader struct {
	ctx              context.Context
	keyPath          pathalg.LocalSourcePath
	displayPath      string
	subject          string
	certs            []*ssh.Certificate
	readFS           ports.OperatorReadFS
	interaction      ports.InteractionPort
	pauseDeadline    func() func()
	maxAttempts      int
	onDiag           func(level uint8, msg string)
	passphraseStager PassphraseStager

	mu      sync.Mutex
	hardErr error
	valid   bool
}

func NewLegacyPEMLoader(cfg LegacyPEMConfig) (*LegacyPEMLoader, error) {
	if cfg.Ctx == nil || !cfg.KeyPath.IsValid() || cfg.ReadFS == nil || cfg.Interaction == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "legacy_pem_loader"))
	}
	attempts := cfg.MaxAttempts
	if attempts <= 0 {
		attempts = DefaultLazyPassphraseRetries
	}
	display := cfg.DisplayPath
	if display == "" {
		display = cfg.KeyPath.String()
	}
	return &LegacyPEMLoader{
		ctx:              cfg.Ctx,
		keyPath:          cfg.KeyPath,
		displayPath:      display,
		subject:          cfg.Subject,
		certs:            cfg.Certs,
		readFS:           cfg.ReadFS,
		interaction:      cfg.Interaction,
		pauseDeadline:    cfg.PauseDeadline,
		maxAttempts:      attempts,
		onDiag:           cfg.OnDiag,
		passphraseStager: cfg.PassphraseStager,
		valid:            true,
	}, nil
}

func (l *LegacyPEMLoader) HardErr() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hardErr
}

func (l *LegacyPEMLoader) setHardErr(err error) {
	if err == nil {
		return
	}
	l.mu.Lock()
	if l.hardErr == nil {
		l.hardErr = err
	}
	l.mu.Unlock()
}

func (l *LegacyPEMLoader) LoadSigners() ([]ssh.Signer, error) {
	if l == nil || !l.valid {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "LegacyPEMLoader"))
	}
	if err := l.ctx.Err(); err != nil {
		l.setHardErr(err)
		return nil, err
	}
	defer callPauseDeadline(l.pauseDeadline)()
	if l.onDiag != nil {
		l.onDiag(3, "loading legacy encrypted PEM key post-hostkey verification")
	}
	signer, err := readAndDecryptInteractive(l.ctx, l.readFS, l.keyPath, l.displayPath, l.subject, algebraic.None[inventory.KeyFingerprint](), l.interaction, l.maxAttempts, l.passphraseStager)
	if err != nil {
		cause, isHard := unwrapHardAuthErr(err)
		if isHard || l.ctx.Err() != nil {
			l.setHardErr(cause)
		}
		return nil, cause
	}
	return []ssh.Signer{AttachMatchingCert(signer, l.certs)}, nil
}

//xops:secretuse
func parseOrVerifyEncryptedHeader(keyBytes []byte, expectedOpt algebraic.Option[inventory.KeyFingerprint]) (ssh.Signer, error) {
	expectedFP, hasExpected := expectedOpt.Get()
	plain, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		if hasExpected && expectedFP.IsValid() && !FingerprintOfSSHKey(plain.PublicKey()).Equal(expectedFP) {
			return nil, wrapHardAuthErr(domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerTOCTOUMismatch))
		}
		return plain, nil
	}
	var miss *ssh.PassphraseMissingError
	if !errors.As(err, &miss) {
		return nil, wrapHardAuthErr(domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseKeyFailed))
	}
	if hasExpected && expectedFP.IsValid() && miss.PublicKey != nil && !FingerprintOfSSHKey(miss.PublicKey).Equal(expectedFP) {
		return nil, wrapHardAuthErr(domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerTOCTOUMismatch))
	}
	return nil, nil
}

//xops:secretuse
func promptDecryptKeyBytes(
	ctx context.Context,
	keyBytes []byte,
	interaction ports.InteractionPort,
	meta decryptPromptMeta,
) (ssh.Signer, error) {
	for range meta.maxAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, wrapHardAuthErr(ctxErr)
		}
		decrypted, stopRetry, pErr := tryPromptDecryptOnce(ctx, interaction, keyBytes, meta)
		if pErr == nil {
			return decrypted, nil
		}
		if stopRetry {
			return nil, pErr
		}
	}
	return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerPassAttempts)
}

//xops:secretuse
func tryPromptDecryptOnce(
	ctx context.Context,
	interaction ports.InteractionPort,
	keyBytes []byte,
	meta decryptPromptMeta,
) (ssh.Signer, bool, error) {
	var (
		decrypted ssh.Signer
		decErr    error
	)
	pErr := interaction.PromptSecret(ctx, meta.req, func(passBox *secret.SecretBox) error {
		if uErr := passBox.Use(func(passBytes []byte) error {
			decrypted, decErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
			return nil
		}); uErr != nil {
			return uErr
		}
		stageVerifiedPassphrase(meta, decrypted, decErr, passBox)
		return nil
	})
	if pErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, true, wrapHardAuthErr(ctxErr)
		}
		return nil, true, domi18n.WrapS(ports.ErrAuthFailed, pErr, domi18n.KeyKeySignerDecryptKeyFailed)
	}
	if decErr != nil {
		return nil, false, decErr
	}
	return decrypted, false, nil
}
