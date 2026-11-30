package keysigner

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// DefaultLazyPassphraseRetries 定义交互式加密私钥口令提示的最大重试次数（ADR-019 B2）。
	DefaultLazyPassphraseRetries = 3
	// maxPassphraseSubjectBytes 对齐 ports.SecretPromptRequest.Subject 的 128 字节上限（portscheck.MaxTokenLen）。
	maxPassphraseSubjectBytes = 128
	// maxPassphraseDisplayPathBytes 限制口令提示正文路径参数字节数，确保结构化 BodyMessage 恒在 512 字节预算内。
	maxPassphraseDisplayPathBytes = 384
)

// LazyPassphraseConfig 描述惰性加密私钥签名器的显式构造入参（构造期零私钥字节、零口令常驻）。
type LazyPassphraseConfig struct {
	Ctx             context.Context
	PubKey          ssh.PublicKey
	AdvertisedPubFP inventory.KeyFingerprint
	KeyPath         pathalg.LocalSourcePath
	DisplayPath     string
	Subject         string
	ReadFS          ports.OperatorReadFS
	Interaction     ports.InteractionPort
	PauseDeadline   func() func()
	MaxAttempts     int
	OnDiag          func(level uint8, msg string)
}

// LazyPassphraseSigner 实现 ssh.AlgorithmSigner 与 ssh.MultiAlgorithmSigner，
// 仅在远端返回 SSH_MSG_USERAUTH_PK_OK 后按需经 OperatorReadFS + PromptSecret（AllowAskpass=true）
// 在同步闭包内临时解密、核验 TOCTOU 公钥指纹并立即签名，退出即清零全部明文缓冲（ADR-019 B2）。
//
//xops:opaque
//xops:failclosed
type LazyPassphraseSigner struct {
	ctx             context.Context
	pubKey          ssh.PublicKey
	advertisedPubFP inventory.KeyFingerprint
	keyPath         pathalg.LocalSourcePath
	displayPath     string
	subject         string
	readFS          ports.OperatorReadFS
	interaction     ports.InteractionPort
	pauseDeadline   func() func()
	maxAttempts     int
	onDiag          func(level uint8, msg string)

	mu      sync.Mutex
	hardErr error
	valid   bool
}

var (
	_ ssh.AlgorithmSigner      = (*LazyPassphraseSigner)(nil)
	_ ssh.MultiAlgorithmSigner = (*LazyPassphraseSigner)(nil)
)

// NewLazyPassphraseSigner 校验入参并构造不持有私钥明文与口令的惰性签名器。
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
		ctx:             cfg.Ctx,
		pubKey:          cfg.PubKey,
		advertisedPubFP: cfg.AdvertisedPubFP,
		keyPath:         cfg.KeyPath,
		displayPath:     display,
		subject:         cfg.Subject,
		readFS:          cfg.ReadFS,
		interaction:     cfg.Interaction,
		pauseDeadline:   cfg.PauseDeadline,
		maxAttempts:     attempts,
		onDiag:          cfg.OnDiag,
		valid:           true,
	}, nil
}

// PublicKey 返回探测阶段呈递给服务端的公钥（不触碰私钥密文与交互提示）。
func (s *LazyPassphraseSigner) PublicKey() ssh.PublicKey {
	if s == nil || !s.valid {
		return nil
	}
	return s.pubKey
}

// Algorithms 返回本签名器底层支持的签名算法偏好顺序（使 RSA 密钥优先协商 rsa-sha2-256 / rsa-sha2-512）。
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

// HardErr 返回签名过程中触发的硬安全错误（如 TOCTOU 公钥指纹变更、符号链接拒绝或上下文取消），
// 供上层 AuthCallback 区分「硬中止」与「3 次口令失败/用户取消后平滑回退」。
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

// Sign 以默认算法签名，委托至 SignWithAlgorithm 执行惰性解密与 TOCTOU 核验。
func (s *LazyPassphraseSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if s == nil || !s.valid || s.pubKey == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "LazyPassphraseSigner"))
	}
	return s.SignWithAlgorithm(rand, data, underlyingCertSignAlgo(s.pubKey.Type()))
}

// SignWithAlgorithm 在暂停握手截止时间窗口内读取私钥、最多重试 maxAttempts 次提示口令、
// 核验解密后公钥指纹一致性防 TOCTOU 并完成单次签名，随后退出闭包清零全部明文。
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
	signer, isHard, err := readAndDecryptInteractive(s.ctx, s.readFS, s.keyPath, s.displayPath, s.subject, algebraic.Some(s.advertisedPubFP), s.interaction, s.maxAttempts)
	if err != nil {
		if isHard || s.ctx.Err() != nil {
			s.setHardErr(err)
			if s.ctx.Err() == nil {
				s.emitDiag(1, "aborted lazy key signing: hard security verification failed")
			}
		}
		return nil, err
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

func readAndDecryptInteractive(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	keyPath pathalg.LocalSourcePath,
	displayPath, subject string,
	expectedPubFP algebraic.Option[inventory.KeyFingerprint],
	interaction ports.InteractionPort,
	maxAttempts int,
) (ssh.Signer, bool, error) {
	raw, err := ReadBoundedFile(ctx, readFS, keyPath, MaxPrivateKeyFileBytes)
	if err != nil {
		wrapped := wrapKeyReadErr(ctx, err, displayPath)
		return nil, ctx.Err() != nil || isHardReadErr(err), wrapped
	}
	var (
		signer ssh.Signer
		isHard bool
	)
	err = secret.WithBytes(raw, func(keyBox *secret.SecretBox) error {
		return keyBox.Use(func(keyBytes []byte) error {
			var pErr error
			signer, isHard, pErr = parseOrVerifyEncryptedHeader(keyBytes, expectedPubFP)
			if pErr != nil || signer != nil {
				return pErr
			}
			promptReq, pErr := buildLazyPassphrasePrompt(displayPath, subject)
			if pErr != nil {
				return domi18n.WrapSentinel(ports.ErrAuthFailed, pErr)
			}
			signer, isHard, pErr = promptDecryptKeyBytes(ctx, keyBytes, interaction, promptReq, maxAttempts)
			return pErr
		})
	})
	if err != nil {
		return nil, isHard || ctx.Err() != nil, err
	}
	return signer, false, nil
}

// LegacyPEMConfig 描述缺 .pub 的老式加密 PEM 延迟认证加载器配置（仅在主机密钥校验通过后触发）。
type LegacyPEMConfig struct {
	Ctx           context.Context
	KeyPath       pathalg.LocalSourcePath
	DisplayPath   string
	Subject       string
	Certs         []*ssh.Certificate
	ReadFS        ports.OperatorReadFS
	Interaction   ports.InteractionPort
	PauseDeadline func() func()
	MaxAttempts   int
	OnDiag        func(level uint8, msg string)
}

// LegacyPEMLoader 封装缺 .pub 的老式加密 PEM 延迟解密回调（用于 ssh.PublicKeysCallback，绝不在主机密钥校验前弹窗）。
//
//xops:opaque
//xops:failclosed
type LegacyPEMLoader struct {
	ctx           context.Context
	keyPath       pathalg.LocalSourcePath
	displayPath   string
	subject       string
	certs         []*ssh.Certificate
	readFS        ports.OperatorReadFS
	interaction   ports.InteractionPort
	pauseDeadline func() func()
	maxAttempts   int
	onDiag        func(level uint8, msg string)

	mu      sync.Mutex
	hardErr error
	valid   bool
}

// NewLegacyPEMLoader 构造缺 .pub 老式加密 PEM 延迟加载器（构造期零私钥字节与口令常驻）。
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
		ctx:           cfg.Ctx,
		keyPath:       cfg.KeyPath,
		displayPath:   display,
		subject:       cfg.Subject,
		certs:         cfg.Certs,
		readFS:        cfg.ReadFS,
		interaction:   cfg.Interaction,
		pauseDeadline: cfg.PauseDeadline,
		maxAttempts:   attempts,
		onDiag:        cfg.OnDiag,
		valid:         true,
	}, nil
}

// HardErr 返回延迟加载老式加密 PEM 期间遇到的硬安全错误（如符号链接拒绝或上下文取消）。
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

// LoadSigners 供 ssh.PublicKeysCallback 在主机密钥校验通过后按需调用：
// 暂停握手截止时间、读取私钥并最多重试 3 次交互解密、配对匹配证书后返回单次签名器列表。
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
	signer, isHard, err := readAndDecryptInteractive(l.ctx, l.readFS, l.keyPath, l.displayPath, l.subject, algebraic.None[inventory.KeyFingerprint](), l.interaction, l.maxAttempts)
	if err != nil {
		if isHard || l.ctx.Err() != nil {
			l.setHardErr(err)
		}
		return nil, err
	}
	return []ssh.Signer{AttachMatchingCert(signer, l.certs)}, nil
}

// parseOrVerifyEncryptedHeader 在明文闭包内解析未加密私钥，并在弹窗提示口令前校验 OpenSSH 加密私钥头部公钥指纹防 TOCTOU。
// 返回 (plain, false, nil) 表示未加密私钥；返回 (nil, false, nil) 表示需继续口令提示；返回 err!=nil 表示硬错误（hard==true）。
//
//xops:secretuse
func parseOrVerifyEncryptedHeader(keyBytes []byte, expectedOpt algebraic.Option[inventory.KeyFingerprint]) (ssh.Signer, bool, error) {
	expectedFP, hasExpected := expectedOpt.Get()
	plain, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		if hasExpected && expectedFP.IsValid() && !FingerprintOfSSHKey(plain.PublicKey()).Equal(expectedFP) {
			return nil, true, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerTOCTOUMismatch)
		}
		return plain, false, nil
	}
	var miss *ssh.PassphraseMissingError
	if !errors.As(err, &miss) {
		return nil, true, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerParseKeyFailed)
	}
	if hasExpected && expectedFP.IsValid() && miss.PublicKey != nil && !FingerprintOfSSHKey(miss.PublicKey).Equal(expectedFP) {
		return nil, true, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerTOCTOUMismatch)
	}
	return nil, false, nil
}

// promptDecryptKeyBytes 在外层私钥明文闭包内循环提示口令（最多 maxAttempts 次）解密私钥。
// 返回值 hard==true 表示遇到上下文取消等硬错误，外层应立即中止握手；hard==false 表示可平滑回退的口令失败/取消。
//
//xops:secretuse
func promptDecryptKeyBytes(
	ctx context.Context,
	keyBytes []byte,
	interaction ports.InteractionPort,
	promptReq ports.SecretPromptRequest,
	maxAttempts int,
) (ssh.Signer, bool, error) {
	for range maxAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, true, ctxErr
		}
		decrypted, stopRetry, pHard, pErr := tryPromptDecryptOnce(ctx, interaction, keyBytes, promptReq)
		if pErr == nil {
			return decrypted, false, nil
		}
		if stopRetry {
			return nil, pHard, pErr
		}
	}
	return nil, false, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyKeySignerPassAttempts)
}

// tryPromptDecryptOnce 触发单次 PromptSecret（AllowAskpass=true）并在嵌套 passBox.Use 闭包内尝试解密。
//
//xops:secretuse
func tryPromptDecryptOnce(
	ctx context.Context,
	interaction ports.InteractionPort,
	keyBytes []byte,
	req ports.SecretPromptRequest,
) (ssh.Signer, bool, bool, error) {
	var (
		decrypted ssh.Signer
		decErr    error
	)
	pErr := interaction.PromptSecret(ctx, req, func(passBox *secret.SecretBox) error {
		return passBox.Use(func(passBytes []byte) error {
			decrypted, decErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
			return nil
		})
	})
	if pErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, true, true, ctxErr
		}
		return nil, true, false, domi18n.WrapS(ports.ErrAuthFailed, pErr, domi18n.KeyKeySignerDecryptKeyFailed)
	}
	if decErr != nil {
		return nil, false, false, decErr
	}
	return decrypted, false, false, nil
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

// boundPromptTail 对交互提示中的路径或主体标识执行控制字符脱敏与按完整 UTF-8 rune 边界的尾部保留裁剪，
// 确保超过端口字节预算的长路径保留末尾关键文件名且不触发 ErrInvalidArgument。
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
