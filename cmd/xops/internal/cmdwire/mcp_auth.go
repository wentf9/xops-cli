package cmdwire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxMCPTokenFileBytes int64 = 4096 + 64

// ResolvedTokenFile 描述已完成路径归并的 MCP Bearer 令牌文件位置。
type ResolvedTokenFile struct {
	Raw      string
	RootDir  pathalg.LocalDir
	FileName pathalg.LocalRootedDest
	FullPath string
}

// BuildMCPTokenVerifier 依据三选一互斥来源（token_ref / token_file / token_env）构造零明文白名单核验回调。
func BuildMCPTokenVerifier(
	rt MCPLaunchRuntime,
	resolved mcpcmd.ResolvedLaunchOptions,
	tf ResolvedTokenFile,
) (func(ctx context.Context, token []byte) (bool, error), *secret.Verifier, error) {
	switch resolved.AuthKind {
	case mcpcmd.TokenSourceRef:
		ref, ok := resolved.Auth.TokenRef.Get()
		if !ok || !ref.IsValid() {
			return nil, nil, i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "mcp.auth.token_ref"), i18n.Str("value", "invalid"))
		}
		return BuildVaultRefTokenVerifier(rt.VaultRouter, ref), nil, nil
	case mcpcmd.TokenSourceFile:
		return BuildTokenFileVerifier(rt.ScopedFS, rt.Entropy, tf)
	case mcpcmd.TokenSourceEnv:
		envName, _ := resolved.Auth.TokenEnv.Get()
		return BuildTokenEnvVerifier(rt.Env, rt.Entropy, envName)
	default:
		return nil, nil, nil
	}
}

// BuildVaultRefTokenVerifier 构造零明文白名单的 Vault 引用核验回调，以常量时间 SecretBox.Equal 比对。
func BuildVaultRefTokenVerifier(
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

// BuildTokenFileVerifier 经 ScopedRootFS + osfs.ReadVerifiedPrivateFile 原子读取令牌文件并构造零明文驻留 Verifier。
func BuildTokenFileVerifier(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	tf ResolvedTokenFile,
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
	readErr := osfs.ReadVerifiedPrivateFile(scopedFS, tf.RootDir, tf.FileName, limits, func(box *secret.SecretBox) error {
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
		return nil, nil, i18n.WrapS(engine.ErrInvalidConfig, readErr, i18n.KeyCmdMCPTokenFileReadFailed, i18n.BoundStr("path", tf.Raw))
	}
	return func(_ context.Context, presented []byte) (bool, error) {
		return verifier.VerifyBytes(presented), nil
	}, verifier, nil
}

// BuildTokenEnvVerifier 经 ports.EnvPort 读取环境变量令牌并在作用域内构造 *secret.Verifier。
func BuildTokenEnvVerifier(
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
