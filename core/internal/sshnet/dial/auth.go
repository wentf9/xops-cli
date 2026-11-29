package dial

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

type authStep struct {
	methodName string
	auth       ssh.AuthMethod
	hardErr    func() error
}

// buildAuthCallback 将不可变封闭 inventory.AuthMethod 编译为有序认证步骤序列，并通过 x/crypto/ssh
// ClientConfig.AuthCallback 按服务端 AllowedMethods 与策略优先级逐步调度（ADR-019 B1/B2/B3）：
//   - 当 d.readFS != nil 时统一编排同跳 AuthPrivateKey + AuthAgent 管线（消除 KeySignerPort 优先短路）；
//   - 惰性口令签名器/老式 PEM 回调遇 3 次口令失败或取消时平滑推进至下一签名器或密码/KI；
//   - 遇 TOCTOU 指纹变更、符号链接拒绝或上下文取消等硬安全错误时立即失败关闭中止握手。
func (d *Dialer) buildAuthCallback(ctx context.Context, hop plan.HopSpec, pauseDeadline func() func()) (ssh.ClientAuthCallback, error) {
	loginPassRef := findLoginPasswordRef(hop.Auth())
	var leaves []inventory.AuthMethod
	if err := flattenAuthLeaves(hop.Auth(), &leaves); err != nil {
		return nil, err
	}
	ordered := filterAndOrderAuthLeaves(leaves, hop.Transport())
	if len(ordered) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	steps, err := d.compileOrderedSteps(ctx, hop, ordered, loginPassRef, pauseDeadline)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	emitDiag(ctx, d.diagSink, 1, "sshnet.dial.auth", hop.Endpoint().String(),
		fmt.Sprintf("prepared %d SSH authentication step(s)", len(steps)))
	return newAuthStepCallback(ctx, steps), nil
}

func newAuthStepCallback(ctx context.Context, steps []authStep) ssh.ClientAuthCallback {
	used := make([]bool, len(steps))
	var lastHardErr func() error
	return func(authCtx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		if lastHardErr != nil {
			if hErr := lastHardErr(); hErr != nil {
				return nil, hErr
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, context.Cause(ctx)
		}
		for i, st := range steps {
			if used[i] || !slices.Contains(authCtx.AllowedMethods, st.methodName) {
				continue
			}
			used[i] = true
			lastHardErr = st.hardErr
			return st.auth, nil
		}
		return nil, nil
	}
}

func (d *Dialer) compileOrderedSteps(
	ctx context.Context,
	hop plan.HopSpec,
	leaves []inventory.AuthMethod,
	loginPassRef algebraic.Option[secret.Ref],
	pauseDeadline func() func(),
) ([]authStep, error) {
	privKeys, agents, err := collectPubkeyLeaves(leaves)
	if err != nil {
		return nil, err
	}
	var (
		all             []authStep
		lastUnavailable error
		pubkeyCompiled  bool
	)
	for _, leaf := range leaves {
		batch, skip, err := d.compileLeafGroup(ctx, hop, leaf, privKeys, agents, loginPassRef, pauseDeadline, &pubkeyCompiled)
		if skip {
			continue
		}
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
				lastUnavailable = err
				continue
			}
			return nil, err
		}
		all = append(all, batch...)
	}
	if len(all) == 0 && lastUnavailable != nil {
		return nil, lastUnavailable
	}
	return all, nil
}

func (d *Dialer) compileLeafGroup(
	ctx context.Context,
	hop plan.HopSpec,
	leaf inventory.AuthMethod,
	privKeys []*inventory.AuthPrivateKey,
	agents []*inventory.AuthAgent,
	loginPassRef algebraic.Option[secret.Ref],
	pauseDeadline func() func(),
	pubkeyCompiled *bool,
) ([]authStep, bool, error) {
	if isPubkeyLeaf(leaf) {
		if *pubkeyCompiled {
			return nil, true, nil
		}
		*pubkeyCompiled = true
		_, agentFirst := leaf.(*inventory.AuthAgent)
		steps, err := d.compileUnifiedPubkeySteps(ctx, hop, privKeys, agents, agentFirst, pauseDeadline)
		return steps, false, err
	}
	st, err := d.compileNonPubkeyLeaf(ctx, hop, leaf, loginPassRef, pauseDeadline)
	if err != nil {
		return nil, false, err
	}
	return []authStep{st}, false, nil
}

func isPubkeyLeaf(m inventory.AuthMethod) bool {
	switch m.(type) {
	case *inventory.AuthPrivateKey, *inventory.AuthAgent:
		return true
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive, *inventory.AuthComposite:
		return false
	default:
		return false
	}
}

func collectPubkeyLeaves(leaves []inventory.AuthMethod) ([]*inventory.AuthPrivateKey, []*inventory.AuthAgent, error) {
	var (
		privKeys []*inventory.AuthPrivateKey
		agents   []*inventory.AuthAgent
	)
	for _, leaf := range leaves {
		switch v := leaf.(type) {
		case *inventory.AuthPrivateKey:
			privKeys = append(privKeys, v)
		case *inventory.AuthAgent:
			agents = append(agents, v)
		case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive, *inventory.AuthComposite:
		default:
			return nil, nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
		}
	}
	return privKeys, agents, nil
}

func (d *Dialer) compileNonPubkeyLeaf(
	ctx context.Context,
	hop plan.HopSpec,
	auth inventory.AuthMethod,
	loginPassRef algebraic.Option[secret.Ref],
	pauseDeadline func() func(),
) (authStep, error) {
	if auth == nil || !auth.IsValid() {
		return authStep{}, domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod")))
	}
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		m, err := d.buildPasswordAuth(ctx, hop, v.PasswordRef(), pauseDeadline)
		if err != nil {
			return authStep{}, err
		}
		return authStep{methodName: "password", auth: m}, nil
	case *inventory.AuthKeyboardInteractive:
		return authStep{
			methodName: "keyboard-interactive",
			auth:       d.buildKeyboardInteractiveAuth(ctx, hop, v, loginPassRef, pauseDeadline),
		}, nil
	case *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthComposite:
		return authStep{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	default:
		return authStep{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func (d *Dialer) compileUnifiedPubkeySteps(
	ctx context.Context,
	hop plan.HopSpec,
	privKeys []*inventory.AuthPrivateKey,
	agents []*inventory.AuthAgent,
	agentFirst bool,
	pauseDeadline func() func(),
) ([]authStep, error) {
	identitiesOnly, allowedFPs := collectAgentPolicy(hop.Transport(), agents)
	if d.readFS == nil {
		pkSteps, err := keysigner.BuildNoReadFSPubkeySteps(keysigner.NoReadFSPubkeyInput{
			Ctx:            ctx,
			KeySigner:      d.keySigner,
			PrivKeys:       privKeys,
			HasAgents:      len(agents) > 0,
			IdentitiesOnly: identitiesOnly,
			AgentFirst:     agentFirst,
			AllowedFPs:     allowedFPs,
			FetchAgent: func() ([]keysigner.AgentKeyEntry, error) {
				return d.fetchAgentEntries(ctx, hop, agents)
			},
			OnDiag: func(level uint8, msg string) {
				emitDiag(ctx, d.diagSink, level, "sshnet.dial.auth", hop.Endpoint().String(), msg)
			},
		})
		if err != nil {
			return nil, err
		}
		return wrapPubkeySteps(pkSteps), nil
	}
	agentEntries, agentErr := d.fetchAgentEntries(ctx, hop, agents)
	if agentErr != nil && (ctx.Err() != nil || !errors.Is(agentErr, ports.ErrSignerUnavailable)) {
		return nil, agentErr
	}
	pkSteps, err := keysigner.BuildUnifiedPubkeySteps(keysigner.UnifiedPubkeyInput{
		Ctx:                    ctx,
		ReadFS:                 d.readFS,
		Vault:                  d.vault,
		Env:                    d.env,
		Interaction:            d.interaction,
		TokenCtx:               d.buildHopTokenContext(hop),
		Subject:                hop.Username().String() + "@" + hop.Endpoint().String(),
		BatchMode:              hop.Transport().BatchMode(),
		IdentitiesOnly:         identitiesOnly,
		AgentFirst:             agentFirst,
		PrivKeys:               privKeys,
		TransportIdentityFiles: hop.Transport().IdentityFiles(),
		TransportCertFiles:     hop.Transport().CertificateFiles(),
		AgentEntries:           agentEntries,
		AgentAllowedFPs:        allowedFPs,
		PauseDeadline:          pauseDeadline,
		OnDiag: func(level uint8, msg string) {
			emitDiag(ctx, d.diagSink, level, "sshnet.dial.auth", hop.Endpoint().String(), msg)
		},
	})
	if err != nil {
		if len(privKeys) == 0 && agentErr != nil {
			return nil, agentErr
		}
		return nil, err
	}
	return wrapPubkeySteps(pkSteps), nil
}

func collectAgentPolicy(tp plan.TransportPolicySpec, agents []*inventory.AuthAgent) (bool, []inventory.KeyFingerprint) {
	identitiesOnly := tp.IdentitiesOnly()
	var allowed []inventory.KeyFingerprint
	for _, a := range agents {
		if a.IdentitiesOnly() {
			identitiesOnly = true
		}
		allowed = append(allowed, a.AllowedFingerprints()...)
	}
	return identitiesOnly, allowed
}

func (d *Dialer) fetchAgentEntries(ctx context.Context, hop plan.HopSpec, agents []*inventory.AuthAgent) ([]keysigner.AgentKeyEntry, error) {
	if len(agents) == 0 {
		return nil, nil
	}
	if d.agent == nil {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SSHAgentPort"))
	}
	var (
		all             []keysigner.AgentKeyEntry
		seenSpec        = make(map[string]bool)
		lastUnavailable error
	)
	for _, a := range agents {
		entries, err := d.fetchSingleAgentEntries(ctx, hop, a, seenSpec)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, ports.ErrSignerUnavailable) {
				lastUnavailable = err
				continue
			}
			return nil, err
		}
		all = append(all, entries...)
	}
	if len(all) == 0 && lastUnavailable != nil {
		return nil, lastUnavailable
	}
	return all, nil
}

func (d *Dialer) fetchSingleAgentEntries(
	ctx context.Context,
	hop plan.HopSpec,
	a *inventory.AuthAgent,
	seenSpec map[string]bool,
) ([]keysigner.AgentKeyEntry, error) {
	effectiveSpec, disabled, err := d.resolveEffectiveAgentSpec(hop, a.Spec())
	if err != nil {
		return nil, err
	}
	if disabled {
		return nil, domi18n.EF(ports.ErrSignerUnavailable, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "agent_auth"), domi18n.Str("state", "identity_agent_none"))
	}
	specKey := ""
	if sp, ok := effectiveSpec.Get(); ok {
		specKey = sp.String()
	}
	if seenSpec[specKey] {
		return nil, nil
	}
	seenSpec[specKey] = true
	keys, err := d.agent.ListAgentKeys(ctx, effectiveSpec)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, domi18n.WrapSentinel(ports.ErrSignerUnavailable, err)
	}
	specCopy := effectiveSpec
	return keysigner.BuildAgentEntries(keys, func(fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
		return d.agent.SignWithAgent(ctx, specCopy, fp, algo, data)
	})
}

func wrapPubkeySteps(steps []keysigner.PubkeyStep) []authStep {
	out := make([]authStep, 0, len(steps))
	for _, st := range steps {
		out = append(out, authStep{
			methodName: "publickey",
			auth:       st.Method,
			hardErr:    st.HardErr,
		})
	}
	return out
}

func (d *Dialer) buildPasswordAuth(ctx context.Context, hop plan.HopSpec, refOpt algebraic.Option[secret.Ref], pauseDeadline func() func()) (ssh.AuthMethod, error) {
	if ref, hasRef := refOpt.Get(); hasRef {
		return d.buildVaultPasswordAuth(ctx, ref)
	}
	// 无预存凭据引用时采用惰性 ssh.PasswordCallback：仅当服务端实际请求 password 认证时才弹窗；
	// 经 ports.CanPromptSecret 判定 TTY 或合规 SSH_ASKPASS 可用性，BatchMode 或不可提示时按 ErrSignerUnavailable 跳过。
	if hop.Transport().BatchMode() || d.interaction == nil || !ports.CanPromptSecret(d.interaction) {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyDialLoginPasswordUnavail)
	}
	promptReq, err := newLoginPasswordPrompt(hop)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return d.buildLazyPasswordCallback(ctx, promptReq, pauseDeadline), nil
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
// 构造按需现场采集口令的惰性 ssh.PasswordCallback，并在提示期间暂停握手 ConnectTimeout。
func (d *Dialer) buildLazyPasswordCallback(ctx context.Context, promptReq ports.SecretPromptRequest, pauseDeadline func() func()) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if pauseDeadline != nil {
			if resume := pauseDeadline(); resume != nil {
				defer resume()
			}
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
		AllowAskpass: true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}
