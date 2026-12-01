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
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeOptions 封装 SFTP / SCP / 中继操作的可选提权规格（ADR-020）；零值表示不启用提权。
type PrivilegeOptions struct {
	Policy         algebraic.Option[inventory.PrivilegePolicy]
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptPassword bool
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
	PromptPassword bool
}

// ResolveTransferPrivilege 校验 SFTP 提权选项、限定 sudo/doas -n 与口令来源并构造不可变 PrivilegeStreamRequest。
func ResolveTransferPrivilege(pp PrivilegePorts, priv PrivilegeOptions) (ResolvedTransferPrivilege, error) {
	pol, hasPol := priv.Policy.Get()
	if !hasPol {
		if priv.TargetUser.IsSome() || priv.PasswordRef.IsSome() || priv.PromptPassword || priv.Timeout.IsSome() || priv.SFTPServerPath.IsSome() {
			return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Privilege.Policy"))
		}
		return ResolvedTransferPrivilege{}, nil
	}
	if !pol.IsValid() {
		return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege.Policy"))
	}
	if pol.Method() == inventory.PrivilegePolicyNone {
		if priv.PasswordRef.IsSome() || priv.PromptPassword {
			return ResolvedTransferPrivilege{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_source"))
		}
		return ResolvedTransferPrivilege{}, nil
	}
	return resolveActiveTransferPrivilege(pp, priv, pol)
}

func resolveActiveTransferPrivilege(pp PrivilegePorts, priv PrivilegeOptions, pol inventory.PrivilegePolicy) (ResolvedTransferPrivilege, error) {
	if pp.PrivRemoteFS == nil {
		return ResolvedTransferPrivilege{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegedRemoteFSPort"))
	}
	method, err := mapSFTPPrivilegeMethod(pol)
	if err != nil {
		return ResolvedTransferPrivilege{}, err
	}
	if err := validateTransferSecretSource(pp, priv, pol.NonInteractive()); err != nil {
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
		NonInteractive: pol.NonInteractive(), PasswordRef: priv.PasswordRef, PromptPassword: priv.PromptPassword,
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

func validateTransferSecretSource(pp PrivilegePorts, priv PrivilegeOptions, nonInteractive bool) error {
	ref, hasRef := priv.PasswordRef.Get()
	if (hasRef && !ref.IsValid()) || (hasRef && priv.PromptPassword) || (priv.PromptPassword && nonInteractive) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_source"))
	}
	if nonInteractive {
		return nil
	}
	if hasRef && pp.Vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if !hasRef && priv.PromptPassword && (pp.Interaction == nil || !pp.Interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

// WithTransferPrivilegePassword 在 pool.WithLease 之外借用提权口令 *secret.SecretBox（0 明文消费，杜绝 LeaseScope 泄漏）。
//
//xops:syncclosure
//xops:borrowed
func WithTransferPrivilegePassword(
	ctx context.Context,
	pp PrivilegePorts,
	resolved ResolvedTransferPrivilege,
	nodeID string,
	fn func(passBox *secret.SecretBox) error,
) error {
	if !resolved.Active || resolved.NonInteractive || (!resolved.PasswordRef.IsSome() && !resolved.PromptPassword) {
		return fn(nil)
	}
	if ref, hasRef := resolved.PasswordRef.Get(); hasRef {
		return pp.Vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", resolved.MethodLabel), domi18n.BoundStr("node", nodeID))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: nodeID,
		TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg),
	})
	if err != nil {
		return err
	}
	return pp.Interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error { return fn(box) })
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

// WithResolvedRemoteFS 在租约外按需借用提权口令并在池租约内打开对应 RemoteFSPort。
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
	if !resolved.Active {
		return p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return OpenRemoteFSOnLease(leaseCtx, pp.PrivRemoteFS, lease, resolved, nil, fn)
		})
	}
	return WithTransferPrivilegePassword(ctx, pp, resolved, nodeID, func(passBox *secret.SecretBox) error {
		return p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
			return OpenRemoteFSOnLease(leaseCtx, pp.PrivRemoteFS, lease, resolved, passBox, fn)
		})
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
	params[prefix+"privilege_prompt_password"] = strconv.FormatBool(priv.PromptPassword)
	if sp, ok := priv.SFTPServerPath.Get(); ok && sp.IsValid() {
		params[prefix+"sftp_server_path"] = sp.String()
	}
}
