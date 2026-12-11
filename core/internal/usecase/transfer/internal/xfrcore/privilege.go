package xfrcore

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

type PrivilegeOptions struct {
	Policy         algebraic.Option[inventory.PrivilegePolicy]
	UseNodeDefault bool
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
	Timeout        algebraic.Option[algebraic.Duration]
	SFTPServerPath algebraic.Option[pathalg.RemotePath]
}

func (p PrivilegeOptions) IsActive() bool {
	if p.UseNodeDefault {
		return true
	}
	pol, ok := p.Policy.Get()
	return ok && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone
}

type VerifiedPrivilegeHook interface {
	//xops:syncclosure
	//xops:borrowed
	OnVerifiedPrivilegeSecret(
		ctx context.Context,
		nodeID string,
		method ports.PrivilegeMethod,
		targetUser algebraic.Option[option.Username],
		//xops:borrowed
		secretBox *secret.SecretBox,
	) error
}

type PrivilegePorts struct {
	PrivRemoteFS          ports.PrivilegedRemoteFSPort
	ShellProbe            ports.ShellProbePort
	Vault                 ports.SecretVault
	Interaction           ports.InteractionPort
	VerifiedPrivilegeHook VerifiedPrivilegeHook
}

func BuildVerifiedPrivilegeCallback(
	hook VerifiedPrivilegeHook,
	nodeID string,
	targetUser algebraic.Option[option.Username],
) privpass.VerifiedSecretCallback {
	if hook == nil {
		return nil
	}
	return func(cbCtx context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
		return hook.OnVerifiedPrivilegeSecret(cbCtx, nodeID, method, targetUser, box)
	}
}

type ResolvedTransferPrivilege struct {
	Active         bool
	IsAuto         bool
	StreamReq      ports.PrivilegeStreamRequest
	MethodLabel    string
	NonInteractive bool
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
}

func (r ResolvedTransferPrivilege) Equal(other ResolvedTransferPrivilege) bool {
	if r.Active != other.Active {
		return false
	}
	if !r.Active {
		return true
	}
	return r.IsAuto == other.IsAuto && r.StreamReq.Equal(other.StreamReq)
}

func ValidateTransferPrivilegeOptions(priv PrivilegeOptions) error {
	_, err := parseTransferPrivilege(priv)
	return err
}

func ResolveTransferPrivilege(pp PrivilegePorts, priv PrivilegeOptions) (ResolvedTransferPrivilege, error) {
	resolved, err := parseTransferPrivilege(priv)
	if err != nil || !resolved.Active {
		return resolved, err
	}
	if err := validateTransferPrivilegePorts(pp, resolved); err != nil {
		return ResolvedTransferPrivilege{}, err
	}
	return resolved, nil
}

func parseTransferPrivilege(priv PrivilegeOptions) (ResolvedTransferPrivilege, error) {
	if !priv.PromptMode.IsZero() && !priv.PromptMode.IsValid() {
		return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege.PromptMode"))
	}
	pol, hasPol := priv.Policy.Get()
	if !hasPol && priv.UseNodeDefault {
		autoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
		if err != nil {
			return ResolvedTransferPrivilege{}, err
		}
		pol, hasPol = autoPol, true
	}
	if !hasPol {
		if priv.TargetUser.IsSome() || priv.PasswordRef.IsSome() || priv.PromptMode == ports.PrivilegePromptForce || priv.Timeout.IsSome() || priv.SFTPServerPath.IsSome() {
			return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Privilege.Policy"))
		}
		return ResolvedTransferPrivilege{}, nil
	}
	if !pol.IsValid() {
		return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege.Policy"))
	}
	if pol.Method() == inventory.PrivilegePolicyNone {
		if priv.TargetUser.IsSome() || priv.PasswordRef.IsSome() || priv.PromptMode == ports.PrivilegePromptForce || priv.Timeout.IsSome() || priv.SFTPServerPath.IsSome() {
			return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege.Policy"))
		}
		return ResolvedTransferPrivilege{}, nil
	}
	return parseActiveTransferPrivilege(priv, pol)
}

func parseActiveTransferPrivilege(priv PrivilegeOptions, pol inventory.PrivilegePolicy) (ResolvedTransferPrivilege, error) {
	method, err := mapSFTPPrivilegeMethod(pol)
	if err != nil {
		return ResolvedTransferPrivilege{}, err
	}
	if err := validateTransferSecretSourceSyntax(priv, pol.NonInteractive()); err != nil {
		return ResolvedTransferPrivilege{}, err
	}
	streamReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: method, Mode: ports.PrivilegeStreamModeSFTPServer, TargetUser: priv.TargetUser,
		NonInteractive: pol.NonInteractive(), Timeout: priv.Timeout, PromptPattern: pol.PromptPattern(), SFTPServerPath: priv.SFTPServerPath,
	})
	if err != nil {
		return ResolvedTransferPrivilege{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	isAuto := pol.Method() == inventory.PrivilegePolicyAuto
	label := method.String()
	if isAuto {
		label = "auto"
	}
	return ResolvedTransferPrivilege{
		Active: true, IsAuto: isAuto, StreamReq: streamReq, MethodLabel: label,
		NonInteractive: pol.NonInteractive(), PasswordRef: priv.PasswordRef, PromptMode: priv.PromptMode.Effective(),
	}, nil
}

func mapSFTPPrivilegeMethod(pol inventory.PrivilegePolicy) (ports.PrivilegeMethod, error) {
	switch pol.Method() {
	case inventory.PrivilegePolicySudo, inventory.PrivilegePolicyAuto:
		return ports.PrivilegeMethodSudo, nil
	case inventory.PrivilegePolicyDoas:
		if !pol.NonInteractive() {
			return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
		}
		return ports.PrivilegeMethodDoas, nil
	case inventory.PrivilegePolicySu:
		return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
	default:
		return ports.PrivilegeMethodInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege.Policy"))
	}
}

func validateTransferSecretSourceSyntax(priv PrivilegeOptions, nonInteractive bool) error {
	ref, hasRef := priv.PasswordRef.Get()
	forcePrompt := priv.PromptMode == ports.PrivilegePromptForce
	if (hasRef && !ref.IsValid()) || (hasRef && forcePrompt) || (forcePrompt && nonInteractive) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_source"))
	}
	return nil
}

func validateTransferPrivilegePorts(pp PrivilegePorts, resolved ResolvedTransferPrivilege) error {
	if pp.PrivRemoteFS == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegedRemoteFSPort"))
	}
	if resolved.NonInteractive {
		return nil
	}
	hasRef := resolved.PasswordRef.IsSome()
	if hasRef && pp.Vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if !hasRef && resolved.PromptMode == ports.PrivilegePromptForce && (pp.Interaction == nil || !pp.Interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

func MaterializeTransferStreamReq(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	resolved ResolvedTransferPrivilege,
) (ports.PrivilegeStreamRequest, error) {
	base := resolved.StreamReq
	outerDialect := base.OuterDialect()
	method := base.Method()
	nonInteractive := base.NonInteractive()
	changed := false
	if outerDialect == execution.DialectUnknown && shellProbe != nil {
		probed, err := cmdbind.ProbePrivilegeOuterDialect(ctx, shellProbe, opener, ErrInvalidRequest, ErrInvalidRequest)
		if err != nil {
			return algebraic.Zero[ports.PrivilegeStreamRequest](), err
		}
		outerDialect = probed
		changed = true
	}
	if resolved.IsAuto {
		res, err := privprobe.ProbeSFTPAuto(ctx, opener, outerDialect, nonInteractive, ErrInvalidRequest)
		if err != nil {
			return algebraic.Zero[ports.PrivilegeStreamRequest](), err
		}
		method, nonInteractive = res.Method, res.NonInteractive
		changed = true
	}
	if !changed {
		return base, nil
	}
	return ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         method,
		Mode:           base.Mode(),
		TargetUser:     base.TargetUser(),
		NonInteractive: nonInteractive,
		Timeout:        base.Timeout(),
		PromptPattern:  base.PromptPattern(),
		SFTPServerPath: base.SFTPServerPath(),
		OuterDialect:   outerDialect,
	})
}

//xops:syncclosure
func OpenRemoteFSOnLease(
	ctx context.Context, privRemoteFS ports.PrivilegedRemoteFSPort,
	//xops:borrowed
	lease *pool.Lease,
	resolved ResolvedTransferPrivilege,
	//xops:borrowed
	passBox *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return OpenRemoteFSOnLeaseWithProbeAndReady(ctx, privRemoteFS, nil, lease, resolved, passBox, nil, fn)
}

//xops:syncclosure
func OpenRemoteFSOnLeaseWithProbe(
	ctx context.Context, privRemoteFS ports.PrivilegedRemoteFSPort, shellProbe ports.ShellProbePort,
	//xops:borrowed
	lease *pool.Lease,
	resolved ResolvedTransferPrivilege,
	//xops:borrowed
	passBox *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return OpenRemoteFSOnLeaseWithProbeAndReady(ctx, privRemoteFS, shellProbe, lease, resolved, passBox, nil, fn)
}

//xops:syncclosure
func OpenRemoteFSOnLeaseWithProbeAndReady(
	ctx context.Context, privRemoteFS ports.PrivilegedRemoteFSPort, shellProbe ports.ShellProbePort,
	//xops:borrowed
	lease *pool.Lease,
	resolved ResolvedTransferPrivilege,
	//xops:borrowed
	passBox *secret.SecretBox,
	onReady func(method ports.PrivilegeMethod, secretSubmitted bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	if !resolved.Active {
		rfs, err := lease.OpenRemoteFS(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = rfs.Close() }()
		return fn(ctx, rfs)
	}
	streamReq, err := MaterializeTransferStreamReq(ctx, shellProbe, lease, resolved)
	if err != nil {
		return err
	}
	if streamReq.NonInteractive() {
		passBox = nil
	}
	readyCB := privpass.BindOnReady(privpass.AttemptInput{OnPrivReady: onReady}, streamReq.Method())
	return withPrivilegedRemoteFSReady(ctx, privRemoteFS, lease, streamReq, passBox, readyCB, fn)
}

//xops:syncclosure
func WithResolvedRemoteFS(
	ctx context.Context,
	p *pool.Pool,
	pp PrivilegePorts,
	connPlan plan.SealedConnectionPlan,
	resolved ResolvedTransferPrivilege,
	nodeID string,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return WithResolvedRemoteFSPolicy(ctx, p, pp, connPlan, resolved, nodeID, false, fn).Err
}

//xops:syncclosure
func WithResolvedRemoteFSPolicy(
	ctx context.Context,
	p *pool.Pool,
	pp PrivilegePorts,
	connPlan plan.SealedConnectionPlan,
	resolved ResolvedTransferPrivilege,
	nodeID string,
	deferPrompt bool,
	fn func(context.Context, ports.RemoteFSPort) error,
) privpass.ExecuteResult[struct{}] {
	if !resolved.Active {
		err := p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return OpenRemoteFSOnLease(leaseCtx, pp.PrivRemoteFS, lease, resolved, nil, fn)
		})
		return privpass.ExecuteResult[struct{}]{Err: err, ErrFromAttempt: true}
	}
	targetHop, _ := connPlan.Target()
	method := resolved.StreamReq.Method()
	spec := privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: resolved.PasswordRef,
			PromptMode: resolved.PromptMode,
			TargetHop:  targetHop,
		},
		NonInteractive:     resolved.NonInteractive,
		AllowLoginFallback: privpass.MethodAllowsLoginFallback(method),
		DeferPrompt:        deferPrompt,
		MethodLabel:        resolved.MethodLabel,
		NodeID:             nodeID,
		Vault:              pp.Vault,
		Interaction:        pp.Interaction,
		OnVerifiedSecret:   BuildVerifiedPrivilegeCallback(pp.VerifiedPrivilegeHook, nodeID, resolved.StreamReq.TargetUser()),
	}
	return privpass.Execute[struct{}](ctx, spec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[struct{}] {
		return runPrivilegedRemoteFSAttempt(ctx, p, pp, connPlan, resolved, method, passBox, in, fn)
	})
}

func OpenPrivilegedRemoteFSWithReady(
	ctx context.Context, port ports.PrivilegedRemoteFSPort,
	//xops:borrowed
	opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	passBox *secret.SecretBox, onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	if rp, ok := port.(ports.PrivilegedRemoteFSReadyPort); ok {
		return rp.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, passBox, onReady)
	}
	rfs, err := port.OpenPrivilegedRemoteFS(ctx, opener, req, passBox)
	if err == nil && onReady != nil {
		onReady(false)
	}
	return rfs, err
}

//xops:syncclosure
func withPrivilegedRemoteFSReady(
	ctx context.Context, port ports.PrivilegedRemoteFSPort,
	//xops:borrowed
	opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	passBox *secret.SecretBox, onReady func(secretSubmitted bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	if rp, ok := port.(ports.PrivilegedRemoteFSReadyPort); ok {
		return rp.WithPrivilegedRemoteFSOnReady(ctx, opener, req, passBox, onReady, fn)
	}
	return port.WithPrivilegedRemoteFS(ctx, opener, req, passBox, func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
		if onReady != nil {
			onReady(false)
		}
		return fn(rfsCtx, rfs)
	})
}

//xops:syncclosure
func runPrivilegedRemoteFSAttempt(
	ctx context.Context, p *pool.Pool, pp PrivilegePorts,
	connPlan plan.SealedConnectionPlan, resolved ResolvedTransferPrivilege, method ports.PrivilegeMethod,
	//xops:borrowed
	passBox *secret.SecretBox, in privpass.AttemptInput,
	fn func(context.Context, ports.RemoteFSPort) error,
) privpass.AttemptResult[struct{}] {
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(method, in.LoginFallbackOnly) {
		effBox = passBox
	}
	var enteredFn bool
	actualMethod := method
	err := p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		streamReq, mErr := MaterializeTransferStreamReq(leaseCtx, pp.ShellProbe, lease, resolved)
		if mErr != nil {
			return mErr
		}
		actualMethod = streamReq.Method()
		attemptBox := effBox
		if streamReq.NonInteractive() {
			attemptBox = nil
		}
		onReady := privpass.BindOnReady(in, actualMethod)
		return withPrivilegedRemoteFSReady(leaseCtx, pp.PrivRemoteFS, lease, streamReq, attemptBox, onReady, func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
			enteredFn = true
			return fn(rfsCtx, rfs)
		})
	})
	return privpass.AttemptResult[struct{}]{
		ProbedMethod: actualMethod,
		Unretryable:  enteredFn,
		Err:          err,
	}
}

func AppendPrivilegeBindingParams(params map[string]string, prefix string, priv PrivilegeOptions) {
	if !priv.IsActive() || params == nil {
		return
	}
	pol, ok := priv.Policy.Get()
	if ok {
		params[prefix+"privilege_method"] = pol.Method().String()
		params[prefix+"privilege_non_interactive"] = strconv.FormatBool(pol.NonInteractive())
	} else if priv.UseNodeDefault {
		params[prefix+"privilege_method"] = inventory.PrivilegePolicyAuto.String()
		params[prefix+"privilege_non_interactive"] = "false"
	}
	targetUser := "root"
	if u, ok := priv.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	params[prefix+"privilege_target_user"] = targetUser
	passRef := "none"
	if ref, ok := priv.PasswordRef.Get(); ok && ref.IsValid() {
		passRef = "ref:" + ref.String()
	}
	params[prefix+"privilege_password_ref"] = passRef
	params[prefix+"privilege_prompt_mode"] = priv.PromptMode.BindingString()
	if sp, ok := priv.SFTPServerPath.Get(); ok && sp.IsValid() {
		params[prefix+"sftp_server_path"] = sp.String()
	}
}
