package dial

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

// buildAuthMethods 将不可变封闭 inventory.AuthMethod 转换为 golang.org/x/crypto/ssh.AuthMethod 列表。
// 在编译前先按 PubkeyAuthentication / PasswordAuthentication / KbdInteractiveAuthentication /
// IdentityAgent=none / PreferredAuthentications 过滤与稳定排序（避免禁用方法触发 Vault/Agent/交互访问）；
// 全部明文机密仅经 SecretVault.WithSecret + box.Use、secret.WithBytes 或受控惰性 ssh.PasswordCallback 消费（零 nolint 豁免）。
func (d *Dialer) buildAuthMethods(ctx context.Context, hop plan.HopSpec) ([]ssh.AuthMethod, error) {
	loginPassRef := findLoginPasswordRef(hop.Auth())
	var leaves []inventory.AuthMethod
	if err := flattenAuthLeaves(hop.Auth(), &leaves); err != nil {
		return nil, err
	}
	ordered := filterAndOrderAuthLeaves(leaves, hop.Transport())
	if len(ordered) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	methods, err := d.compileOrderedLeaves(ctx, hop, ordered, loginPassRef)
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	return methods, nil
}

// compileOrderedLeaves 依次编译经策略过滤与排序后的叶认证方式：
// 单个叶方式因签名源/交互不可用（ErrSignerUnavailable）跳过时继续尝试后续方式；
// 凡安全/凭据硬错误（INV-F1 指纹失配、Vault 锁定、软链拒绝、坏 PEM/错口令）或上下文取消均立即失败关闭。
func (d *Dialer) compileOrderedLeaves(
	ctx context.Context,
	hop plan.HopSpec,
	leaves []inventory.AuthMethod,
	loginPassRef algebraic.Option[secret.Ref],
) ([]ssh.AuthMethod, error) {
	var all []ssh.AuthMethod
	var lastUnavailable error
	for _, leaf := range leaves {
		ms, err := d.compileAuthLeaf(ctx, hop, leaf, loginPassRef)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
				lastUnavailable = err
				continue
			}
			return nil, err
		}
		all = append(all, ms...)
	}
	if len(all) == 0 && lastUnavailable != nil {
		return nil, lastUnavailable
	}
	return all, nil
}

func (d *Dialer) compileAuthLeaf(ctx context.Context, hop plan.HopSpec, auth inventory.AuthMethod, loginPassRef algebraic.Option[secret.Ref]) ([]ssh.AuthMethod, error) {
	if auth == nil || !auth.IsValid() {
		return nil, domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod")))
	}
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		m, err := d.buildPasswordAuth(ctx, hop, v.PasswordRef())
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{m}, nil
	case *inventory.AuthPrivateKey:
		return d.buildPrivateKeyAuth(ctx, hop, v)
	case *inventory.AuthAgent:
		return d.buildAgentAuth(ctx, hop, v.Spec())
	case *inventory.AuthKeyboardInteractive:
		return []ssh.AuthMethod{d.buildKeyboardInteractiveAuth(ctx, hop, v, loginPassRef)}, nil
	case *inventory.AuthComposite:
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	default:
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func (d *Dialer) buildPasswordAuth(ctx context.Context, hop plan.HopSpec, refOpt algebraic.Option[secret.Ref]) (ssh.AuthMethod, error) {
	if ref, hasRef := refOpt.Get(); hasRef {
		return d.buildVaultPasswordAuth(ctx, ref)
	}
	// 无预存凭据引用时采用惰性 ssh.PasswordCallback：仅当服务端实际请求 password 认证时才弹窗，
	// 杜绝 AuthComposite 中公钥/Agent 先行成功前误弹窗；BatchMode 或不可交互时返回同时包装
	// ErrAuthFailed 与 ErrSignerUnavailable 的错误（组合链中跳过，单独使用时 fail-closed）。
	if hop.Transport().BatchMode() || d.interaction == nil || !d.interaction.CanInteract() {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyDialLoginPasswordUnavail)
	}
	promptReq, err := newLoginPasswordPrompt(hop)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return d.buildLazyPasswordCallback(ctx, promptReq), nil
}

func (d *Dialer) buildVaultPasswordAuth(ctx context.Context, ref secret.Ref) (ssh.AuthMethod, error) {
	if d.vault == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	var method ssh.AuthMethod
	err := d.vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		return box.Use(func(plain []byte) error {
			method = ssh.Password(string(plain))
			return nil
		})
	})
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyDialReadPasswordFailed)
	}
	return method, nil
}

// buildLazyPasswordCallback 通过 xopsvet 受控窄模式（secrettaint/linearlease 槽 0 放行，0 nolint）
// 构造按需现场采集口令的惰性 ssh.PasswordCallback。
func (d *Dialer) buildLazyPasswordCallback(ctx context.Context, promptReq ports.SecretPromptRequest) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		var pw string
		if err := d.interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		}); err != nil {
			return "", domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyDialReadPasswordFailed)
		}
		return pw, nil
	})
}

func newLoginPasswordPrompt(hop plan.HopSpec) (ports.SecretPromptRequest, error) {
	titleMsg := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
	bodyMsg := domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
	return ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      hop.Username().String() + "@" + hop.Endpoint().String(),
		AllowEmpty:   true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}

func (d *Dialer) buildAgentAuth(ctx context.Context, hop plan.HopSpec, spec algebraic.Option[inventory.AgentSpec]) ([]ssh.AuthMethod, error) {
	effectiveSpec, disabled, err := d.resolveEffectiveAgentSpec(hop, spec)
	if err != nil {
		return nil, err
	}
	if disabled {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "agent_auth"), domi18n.Str("state", "identity_agent_none"))
	}
	if d.agent == nil {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SSHAgentPort"))
	}
	keys, err := d.agent.ListAgentKeys(ctx, effectiveSpec)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, domi18n.WrapSentinel(ports.ErrSignerUnavailable, err)
	}
	signers, err := keysigner.WrapPortSigners(keys, func(fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
		return d.agent.SignWithAgent(ctx, effectiveSpec, fp, algo, data)
	})
	if err != nil {
		return nil, err
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signers...)}, nil
}

func (d *Dialer) buildPrivateKeyAuth(ctx context.Context, hop plan.HopSpec, v *inventory.AuthPrivateKey) ([]ssh.AuthMethod, error) {
	// 当密钥或证书路径包含跳板级 % 令牌（如 %h/%p/%r/%n/%C）且注入了 ReadFS 时，
	// 直接走带 hop TokenContext 的 ReadFS 加载路径，避免经无 hop 上下文的 KeySigner 重复加载或展开缺失。
	useReadFSDirectly := d.readFS != nil && privateKeyUsesHopTokens(v)
	var signers []ssh.Signer
	if !useReadFSDirectly && d.keySigner != nil {
		ks, err := d.loadSignersFromKeyPort(ctx, v)
		if err == nil {
			signers = append(signers, ks...)
		} else if ctx.Err() != nil || !errors.Is(err, ports.ErrSignerUnavailable) || d.readFS == nil {
			return nil, err
		}
	}
	if len(signers) == 0 && d.readFS != nil {
		fsSigners, err := d.loadSignersFromReadFS(ctx, hop, v)
		if err != nil {
			return nil, err
		}
		signers = append(signers, fsSigners...)
	}
	if len(signers) == 0 {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonEitherMissingDep, domi18n.Str("first", "KeySignerPort"), domi18n.Str("second", "OperatorReadFS"))
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signers...)}, nil
}

func privateKeyUsesHopTokens(v *inventory.AuthPrivateKey) bool {
	for _, kp := range v.KeyPaths().Slice() {
		if strings.Contains(kp.String(), "%") {
			return true
		}
	}
	for _, cp := range v.CertPaths() {
		if strings.Contains(cp.String(), "%") {
			return true
		}
	}
	return false
}

// loadSignersFromKeyPort 保留 KeySignerPort 返回的原始安全错误语义（INV-F1 / Vault 锁定 / 软链拒绝等），
// 绝不无条件包装为 ErrSignerUnavailable，确保 AuthComposite 对硬安全错误严格失败关闭。
func (d *Dialer) loadSignersFromKeyPort(ctx context.Context, v *inventory.AuthPrivateKey) ([]ssh.Signer, error) {
	keys, err := d.keySigner.ListPublicKeys(ctx, v)
	if err != nil {
		return nil, err
	}
	return keysigner.WrapPortSigners(keys, func(fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
		return d.keySigner.Sign(ctx, fp, algo, data)
	})
}

func (d *Dialer) loadSignersFromReadFS(ctx context.Context, hop plan.HopSpec, v *inventory.AuthPrivateKey) ([]ssh.Signer, error) {
	tc := d.buildHopTokenContext(hop)
	certs, err := keysigner.LoadCertificates(ctx, d.readFS, d.env, tc, v.CertPaths())
	if err != nil {
		return nil, err
	}
	skipNotFound := v.Passphrase().IsNone()
	var rawSigners []ssh.Signer
	for _, kp := range v.KeyPaths().Slice() {
		s, lErr := keysigner.LoadPrivateKeyFile(ctx, d.readFS, d.vault, d.env, tc, kp, v.Passphrase())
		if lErr != nil {
			if skipNotFound && ctx.Err() == nil && errors.Is(lErr, ports.ErrNotFound) {
				continue
			}
			return nil, lErr
		}
		rawSigners = append(rawSigners, s)
	}
	if len(rawSigners) == 0 {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyKeySignerNoKeysFound)
	}
	if err := keysigner.VerifyPassphraseBindingLoaded(rawSigners, v.Passphrase()); err != nil {
		return nil, err
	}
	signers := make([]ssh.Signer, 0, len(rawSigners))
	for _, s := range rawSigners {
		signers = append(signers, keysigner.AttachMatchingCert(s, certs))
	}
	return signers, nil
}
