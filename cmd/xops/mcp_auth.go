package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// maxMCPTokenFileBytes 限制 MCP Bearer 令牌文件读取字节上限（4096B 规范上限 + 尾换行冗余）。
	maxMCPTokenFileBytes int64 = 4096 + 64
	// maxBlankTokenCheckBytes 为启动期零明文空白令牌文件自检的最大长度上限。
	maxBlankTokenCheckBytes = 64
)

func buildMCPTokenVerifier(
	rt *wiredRuntime,
	resolved mcpcmd.ResolvedLaunchOptions,
	tf resolvedTokenFile,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	switch resolved.AuthKind {
	case mcpcmd.TokenSourceRef:
		ref, ok := resolved.Auth.TokenRef.Get()
		if !ok || !ref.IsValid() {
			return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "mcp.auth.token_ref"), i18n.Str("value", "invalid"))
		}
		return buildVaultRefTokenVerifier(rt.vaultRouter, ref), nil, nil
	case mcpcmd.TokenSourceFile:
		return buildTokenFileVerifier(rt.scopedFS, rt.entropy, tf)
	case mcpcmd.TokenSourceEnv:
		envName, _ := resolved.Auth.TokenEnv.Get()
		return buildTokenEnvVerifier(rt.env, rt.entropy, envName)
	default:
		return nil, nil, nil
	}
}

// buildVaultRefTokenVerifier 构造零明文白名单的 Vault 引用核验回调：
// 每次鉴权经 SecretVault.WithSecret 借出 *secret.SecretBox，并以常量时间 SecretBox.Equal 比对，
// 全程不驻留明文且不触发 SecretBox.Use 白名单约束。
func buildVaultRefTokenVerifier(
	vaultPort ports.SecretVault,
	ref secret.Ref,
) func(ctx context.Context, token []byte) (bool, error) {
	return func(ctx context.Context, presented []byte) (bool, error) {
		if len(presented) == 0 {
			return false, nil
		}
		var matched bool
		err := vaultPort.WithSecret(ctx, ref, func(stored *secret.SecretBox) error {
			if !stored.IsValid() || stored.Len() == 0 {
				return nil
			}
			cand := bytes.Clone(presented)
			return secret.WithBytes(cand, func(presBox *secret.SecretBox) error {
				matched = stored.Equal(presBox)
				return nil
			})
		})
		if err != nil {
			return false, err
		}
		return matched, nil
	}
}

// buildTokenFileVerifier 经 ScopedRootFS + osfs.ReadVerifiedPrivateFile 句柄级原子校验并读入令牌文件
// （拒绝软链、目录、宽权限与超限文件），使用每进程 32B 随机密钥构造零明文驻留的 *secret.Verifier。
func buildTokenFileVerifier(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	tf resolvedTokenFile,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	limits, err := ports.NewReadLimits(maxMCPTokenFileBytes)
	if err != nil {
		return nil, nil, i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdMCPTokenVerifierInitFailed)
	}
	hmacKey, err := generateVerifierKey(entropy)
	if err != nil {
		return nil, nil, err
	}
	defer clear(hmacKey[:])

	var verifier *secret.Verifier
	var tokenLen int
	readErr := osfs.ReadVerifiedPrivateFile(scopedFS, tf.rootDir, tf.fileName, limits, func(box *secret.SecretBox) error {
		if !box.IsValid() || box.Len() == 0 {
			return i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenEmpty, i18n.Str("source", "token_file"))
		}
		v, vErr := secret.NewVerifier(hmacKey, box)
		if vErr != nil {
			return i18n.WrapS(engine.ErrInvalidConfig, vErr, i18n.KeyCmdMCPTokenVerifierInitFailed)
		}
		verifier, tokenLen = v, box.Len()
		return nil
	})
	if readErr != nil {
		if verifier != nil {
			verifier.Wipe()
		}
		if errors.Is(readErr, engine.ErrInvalidConfig) {
			return nil, nil, readErr
		}
		return nil, nil, i18n.WrapS(engine.ErrInvalidConfig, readErr, i18n.KeyCmdMCPTokenFileReadFailed, i18n.BoundStr("path", tf.raw))
	}
	if isBlankTokenFileVerifier(verifier, tokenLen) {
		verifier.Wipe()
		return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenEmpty, i18n.Str("source", "token_file"))
	}
	return func(_ context.Context, presented []byte) (bool, error) {
		return verifyTokenFileBytes(verifier, presented), nil
	}, verifier, nil
}

// buildTokenEnvVerifier 经 ports.EnvPort 读取环境变量令牌，去除首尾空白并校验非空与合法字符集后，
// 在 secret.WithBytes 作用域内构造 *secret.Verifier 并立即 clear() 局部明文切片。
func buildTokenEnvVerifier(
	env ports.EnvPort,
	entropy ports.Entropy,
	envName string,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	if env == nil {
		return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdEnvNotInitialized)
	}
	raw, ok := env.LookupEnv(envName)
	trimmed := strings.TrimSpace(raw)
	if !ok || trimmed == "" {
		return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenEmpty, i18n.Str("source", "token_env"))
	}
	if !isValidBearerSecretValue(trimmed) {
		return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenInvalidSyntax, i18n.Str("source", "token_env"))
	}
	hmacKey, err := generateVerifierKey(entropy)
	if err != nil {
		return nil, nil, err
	}
	defer clear(hmacKey[:])

	buf := []byte(trimmed)
	defer clear(buf)
	var verifier *secret.Verifier
	if err := secret.WithBytes(buf, func(box *secret.SecretBox) error {
		v, vErr := secret.NewVerifier(hmacKey, box)
		if vErr != nil {
			return i18n.WrapS(engine.ErrInvalidConfig, vErr, i18n.KeyCmdMCPTokenVerifierInitFailed)
		}
		verifier = v
		return nil
	}); err != nil {
		return nil, nil, err
	}
	return func(_ context.Context, presented []byte) (bool, error) {
		return verifier.VerifyBytes(presented), nil
	}, verifier, nil
}

func generateVerifierKey(entropy ports.Entropy) ([sha256.Size]byte, error) {
	var key [sha256.Size]byte
	if entropy == nil {
		return key, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenVerifierInitFailed)
	}
	if _, err := io.ReadFull(entropy, key[:]); err != nil {
		clear(key[:])
		return [sha256.Size]byte{}, i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdMCPTokenVerifierInitFailed)
	}
	return key, nil
}

// verifyTokenFileBytes 恒定求值精确匹配、Unix LF 尾缀与 Windows CRLF 尾缀三项常量时间 HMAC 校验，
// 零短路防尾缀侧信道，并在退出前无条件清零临时缓冲。
func verifyTokenFileBytes(v *secret.Verifier, presented []byte) bool {
	if len(presented) == 0 || !v.IsValid() {
		return false
	}
	buf := make([]byte, len(presented)+2)
	defer clear(buf)
	copy(buf, presented)
	mExact := v.VerifyBytes(buf[:len(presented)])
	buf[len(presented)] = '\n'
	mLF := v.VerifyBytes(buf[:len(presented)+1])
	buf[len(presented)] = '\r'
	buf[len(presented)+1] = '\n'
	mCRLF := v.VerifyBytes(buf[:len(presented)+2])
	return mExact || mLF || mCRLF
}

func isBlankTokenFileVerifier(v *secret.Verifier, n int) bool {
	if n <= 0 || !v.IsValid() {
		return true
	}
	if v.VerifyBytes([]byte("\n")) || v.VerifyBytes([]byte("\r\n")) || v.VerifyBytes([]byte("\r")) {
		return true
	}
	if n > maxBlankTokenCheckBytes {
		return false
	}
	for _, ch := range [2]byte{' ', '\t'} {
		if matchesRepeatedWhitespace(v, ch, n) {
			return true
		}
	}
	return false
}

func matchesRepeatedWhitespace(v *secret.Verifier, ch byte, n int) bool {
	buf := bytes.Repeat([]byte{ch}, n)
	if v.VerifyBytes(buf) {
		return true
	}
	if n >= 1 {
		buf[n-1] = '\n'
		if v.VerifyBytes(buf) {
			return true
		}
	}
	if n >= 2 {
		buf[n-2] = '\r'
		buf[n-1] = '\n'
		if v.VerifyBytes(buf) {
			return true
		}
	}
	return false
}

func isValidBearerSecretValue(tok string) bool {
	if len(tok) == 0 || !utf8.ValidString(tok) {
		return false
	}
	for i := range len(tok) {
		if tok[i] <= 0x20 || tok[i] == 0x7f {
			return false
		}
	}
	return true
}
