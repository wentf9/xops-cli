package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// maxMCPTokenFileBytes 限制 MCP Bearer 令牌文件读取字节上限（4096B 规范上限 + 尾换行冗余）。
const maxMCPTokenFileBytes int64 = 4096 + 64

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
// （拒绝软链、目录、宽权限与超限文件），在领域层通过 secret.NewBearerTokenFileVerifier 完成单尾换行剥离、
// 非空与合法 Bearer 语法校验并构造零明文驻留的 *secret.Verifier（运行期仅需单次 VerifyBytes）。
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
	readErr := osfs.ReadVerifiedPrivateFile(scopedFS, tf.rootDir, tf.fileName, limits, func(box *secret.SecretBox) error {
		v, vErr := secret.NewBearerTokenFileVerifier(hmacKey, box)
		if vErr != nil {
			return mapBearerVerifierError(vErr, "token_file")
		}
		verifier = v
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
	return func(_ context.Context, presented []byte) (bool, error) {
		return verifier.VerifyBytes(presented), nil
	}, verifier, nil
}

// buildTokenEnvVerifier 经 ports.EnvPort 读取环境变量令牌，去除首尾空白后在 secret.WithBytes 作用域内
// 调用 secret.NewBearerTokenVerifier 校验合法语法并构造 *secret.Verifier，退出前立即 clear() 局部明文切片。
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
	hmacKey, err := generateVerifierKey(entropy)
	if err != nil {
		return nil, nil, err
	}
	defer clear(hmacKey[:])

	buf := []byte(trimmed)
	defer clear(buf)
	var verifier *secret.Verifier
	if err := secret.WithBytes(buf, func(box *secret.SecretBox) error {
		v, vErr := secret.NewBearerTokenVerifier(hmacKey, box)
		if vErr != nil {
			return mapBearerVerifierError(vErr, "token_env")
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

func mapBearerVerifierError(err error, source string) error {
	if errors.Is(err, secret.ErrEmptyBearerToken) {
		return i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenEmpty, i18n.Str("source", source))
	}
	if errors.Is(err, secret.ErrInvalidBearerToken) {
		return i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdMCPTokenInvalidSyntax, i18n.Str("source", source))
	}
	return i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdMCPTokenVerifierInitFailed)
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
