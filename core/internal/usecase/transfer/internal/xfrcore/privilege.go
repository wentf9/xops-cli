package xfrcore

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeOptions 封装 SFTP / SCP / 中继操作的可选提权规格（ADR-020）；零值表示不启用提权。
type PrivilegeOptions struct {
	Policy         algebraic.Option[inventory.PrivilegePolicy]
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
	Timeout        algebraic.Option[algebraic.Duration]
	SFTPServerPath algebraic.Option[pathalg.RemotePath]
}

// IsActive 报告 PrivilegeOptions 是否配置了有效且非 PrivilegePolicyNone 的提权策略。
func (p PrivilegeOptions) IsActive() bool {
	pol, ok := p.Policy.Get()
	return ok && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone
}

// PrivilegePorts 聚合提权 SFTP 所需的可选出站端口依赖（零状态纯值传参）。
type PrivilegePorts struct {
	PrivRemoteFS ports.PrivilegedRemoteFSPort
	Vault        ports.SecretVault
	Interaction  ports.InteractionPort
}

// ResolvedTransferPrivilege 保存校验并归一化后的提权 SFTP 执行规格。
type ResolvedTransferPrivilege struct {
	Active         bool
	StreamReq      ports.PrivilegeStreamRequest
	MethodLabel    string
	NonInteractive bool
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
}

// ValidateTransferPrivilegeOptions 校验提权选项本身的纯语法与字段不变量（不检查运行时出站端口依赖），
// 供批量操作在请求级默认策略可能被全部目标覆写时做前置校验；每个实际生效目标仍须经 ResolveTransferPrivilege 验证端口就绪。
func ValidateTransferPrivilegeOptions(priv PrivilegeOptions) error {
	_, err := parseTransferPrivilege(priv)
	return err
}

// ResolveTransferPrivilege 校验 SFTP 提权选项、限定 sudo/doas -n 与口令来源并构造不可变 PrivilegeStreamRequest，
// 同时验证运行期所需出站端口（PrivilegedRemoteFSPort/SecretVault/InteractionPort）均已就绪。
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
		if priv.PasswordRef.IsSome() || priv.PromptMode == ports.PrivilegePromptForce {
			return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_source"))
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
	return ResolvedTransferPrivilege{
		Active: true, StreamReq: streamReq, MethodLabel: method.String(),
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

// OpenRemoteFSOnLease 在已借用连接池租约上按提权配置打开常规或提权 RemoteFSPort。
//
//xops:syncclosure
func OpenRemoteFSOnLease(
	ctx context.Context,
	privRemoteFS ports.PrivilegedRemoteFSPort,
	//xops:borrowed
	lease *pool.Lease,
	resolved ResolvedTransferPrivilege,
	//xops:borrowed
	passBox *secret.SecretBox,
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
	return privRemoteFS.WithPrivilegedRemoteFS(ctx, lease, resolved.StreamReq, passBox, fn)
}

// WithResolvedRemoteFS 在租约外按需借用提权口令（含 sudo/doas 登录密码自动复用与按需交互提示），
// 并在池租约内打开对应 RemoteFSPort。
//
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

// WithResolvedRemoteFSPolicy 在租约外按统一提权口令策略打开常规或提权 RemoteFSPort，
// 并返回 privpass.ExecuteResult[struct{}] 供批量上传（并发与异构顺序非强制阶段）识别需主协程延迟交互提示的目标。
//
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
	}
	return privpass.Execute[struct{}](ctx, spec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[struct{}] {
		var effBox *secret.SecretBox
		if privpass.ShouldUseBoxForMethod(method, in.LoginFallbackOnly) {
			effBox = passBox
		}
		var enteredFn bool
		err := p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return OpenRemoteFSOnLease(leaseCtx, pp.PrivRemoteFS, lease, resolved, effBox, func(rfsCtx context.Context, rfs ports.RemoteFSPort) error {
				enteredFn = true
				return fn(rfsCtx, rfs)
			})
		})
		return privpass.AttemptResult[struct{}]{ProbedMethod: method, Unretryable: enteredFn, Err: err}
	})
}

// AppendPrivilegeBindingParams 将脱敏后的提权元数据写入 OperationBinding.Parameters 防审批篡改。
func AppendPrivilegeBindingParams(params map[string]string, prefix string, priv PrivilegeOptions) {
	if !priv.IsActive() || params == nil {
		return
	}
	pol, _ := priv.Policy.Get()
	params[prefix+"privilege_method"] = pol.Method().String()
	params[prefix+"privilege_non_interactive"] = strconv.FormatBool(pol.NonInteractive())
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
