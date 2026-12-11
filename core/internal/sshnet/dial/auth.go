package dial

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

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

func (d *Dialer) buildAuthCallback(ctx context.Context, hop plan.HopSpec, pauseDeadline func() func(), stager *hopSecretStager) (ssh.ClientAuthCallback, error) {
	loginPassRef := findLoginPasswordRef(hop.Auth())
	var leaves []inventory.AuthMethod
	if err := flattenAuthLeaves(hop.Auth(), &leaves); err != nil {
		return nil, err
	}
	ordered := filterAndOrderAuthLeaves(leaves, hop.Transport())
	if len(ordered) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	steps, err := d.compileOrderedSteps(ctx, hop, ordered, loginPassRef, pauseDeadline, stager)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialNoAuthMethods)
	}
	emitDiag(ctx, d.diagSink, 1, "sshnet.dial.auth", hop.Endpoint().String(),
		fmt.Sprintf("prepared %d SSH authentication step(s)", len(steps)))
	return newAuthStepCallback(ctx, steps, stager), nil
}

func newAuthStepCallback(ctx context.Context, steps []authStep, stager *hopSecretStager) ssh.ClientAuthCallback {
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
			stager.onAuthStepDispatch(i, len(authCtx.PartialSuccessMethods))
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
	stager *hopSecretStager,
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
		batch, skip, err := d.compileLeafGroup(ctx, hop, leaf, privKeys, agents, loginPassRef, pauseDeadline, stager, &pubkeyCompiled)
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
	stager *hopSecretStager,
	pubkeyCompiled *bool,
) ([]authStep, bool, error) {
	if isPubkeyLeaf(leaf) {
		if *pubkeyCompiled {
			return nil, true, nil
		}
		*pubkeyCompiled = true
		_, agentFirst := leaf.(*inventory.AuthAgent)
		steps, err := d.compileUnifiedPubkeySteps(ctx, hop, privKeys, agents, agentFirst, pauseDeadline, stager)
		return steps, false, err
	}
	st, err := d.compileNonPubkeyLeaf(ctx, hop, leaf, loginPassRef, pauseDeadline, stager)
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
	stager *hopSecretStager,
) (authStep, error) {
	if auth == nil || !auth.IsValid() {
		return authStep{}, domi18n.WrapSentinel(ports.ErrAuthFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthMethod")))
	}
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		m, err := d.buildPasswordAuth(ctx, hop, v.PasswordRef(), pauseDeadline, stager)
		if err != nil {
			return authStep{}, err
		}
		return authStep{methodName: "password", auth: m}, nil
	case *inventory.AuthKeyboardInteractive:
		return authStep{
			methodName: "keyboard-interactive",
			auth:       d.buildKeyboardInteractiveAuth(ctx, hop, v, loginPassRef, pauseDeadline, stager),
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
	stager *hopSecretStager,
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
	var (
		passStager  keysigner.PassphraseStager
		keyObserver keysigner.VerifiedKeyObserver
	)
	if stager != nil {
		passStager = stager
		keyObserver = stager
	}
	pkSteps, err := keysigner.BuildUnifiedPubkeySteps(keysigner.UnifiedPubkeyInput{
		Ctx:                    ctx,
		ReadFS:                 d.readFS,
		Vault:                  d.vault,
		Env:                    d.env,
		Interaction:            d.interaction,
		TokenCtx:               d.buildHopTokenContext(hop),
		Subject:                formatHopPromptSubject(hop),
		BatchMode:              hop.Transport().BatchMode(),
		IdentitiesOnly:         identitiesOnly,
		AgentFirst:             agentFirst,
		PrivKeys:               privKeys,
		TransportIdentityFiles: hop.Transport().IdentityFiles(),
		TransportCertFiles:     hop.Transport().CertificateFiles(),
		AgentEntries:           agentEntries,
		AgentAllowedFPs:        allowedFPs,
		PauseDeadline:          pauseDeadline,
		PassphraseStager:       passStager,
		KeyObserver:            keyObserver,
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

func (d *Dialer) buildPasswordAuth(ctx context.Context, hop plan.HopSpec, refOpt algebraic.Option[secret.Ref], pauseDeadline func() func(), stager *hopSecretStager) (ssh.AuthMethod, error) {
	if ref, hasRef := refOpt.Get(); hasRef {
		return d.buildVaultPasswordAuth(ctx, ref)
	}
	if hop.Transport().BatchMode() || d.interaction == nil || !ports.CanPromptSecret(d.interaction) {
		return nil, domi18n.WrapS(ports.ErrAuthFailed, ports.ErrSignerUnavailable, domi18n.KeyDialLoginPasswordUnavail)
	}
	promptReq, err := newLoginPasswordPrompt(hop)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return d.buildLazyPasswordCallback(ctx, promptReq, pauseDeadline, stager), nil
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

// buildLazyPasswordCallback 保持 xopsvet/secrettaint 槽 0 窄模式闭包形状，在弹窗期间暂停 ConnectTimeout 并同步暂存密文。
func (d *Dialer) buildLazyPasswordCallback(ctx context.Context, promptReq ports.SecretPromptRequest, pauseDeadline func() func(), stager *hopSecretStager) ssh.AuthMethod {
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
			stager.stagePassword(box)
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

const maxDialPromptSubjectBytes = 128

func formatHopPromptSubject(hop plan.HopSpec) string {
	if !hop.IsValid() {
		return ""
	}
	user, ep := hop.Username().String(), hop.Endpoint().String()
	if user != "" && ep != "" {
		return boundDialUserEndpoint(user, ep, maxDialPromptSubjectBytes)
	}
	if ep != "" {
		return domi18n.BoundDisplayText(ep, maxDialPromptSubjectBytes)
	}
	return domi18n.BoundDisplayText(user, maxDialPromptSubjectBytes)
}

func boundDialUserEndpoint(user, ep string, maxBytes int) string {
	raw := user + "@" + ep
	if len(raw) <= maxBytes {
		return raw
	}
	prefix := user + "@..."
	if rem := maxBytes - len(prefix); rem > 0 {
		start := len(ep) - rem
		for start < len(ep) && !utf8.RuneStart(ep[start]) {
			start++
		}
		if start < len(ep) {
			return prefix + ep[start:]
		}
	}
	return domi18n.BoundDisplayText(raw, maxBytes)
}

func newLoginPasswordPrompt(hop plan.HopSpec) (ports.SecretPromptRequest, error) {
	titleMsg := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
	bodyMsg := domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
	return ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      formatHopPromptSubject(hop),
		AllowEmpty:   true,
		AllowAskpass: true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}
