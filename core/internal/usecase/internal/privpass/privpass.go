package privpass

import (
	"context"
	"errors"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// PromptGroup 区分提权交互口令所属认证域，用于批量延迟重试按认证域分组提示，
// 防止将当前登录用户口令（sudo/doas）与目标提权用户口令（su）混用；顺序上 PromptGroupUser 先于 PromptGroupTarget。
type PromptGroup uint8

const (
	PromptGroupUnknown PromptGroup = iota // 未确定（非延迟重试态或未知提权方法）
	PromptGroupUser                       // 当前登录用户口令域（sudo / doas）
	PromptGroupTarget                     // 目标提权用户口令域（su）
)

// String 返回 PromptGroup 对应的规范小写名称。
func (g PromptGroup) String() string {
	switch g {
	case PromptGroupUser:
		return "user"
	case PromptGroupTarget:
		return "target"
	default:
		return "unknown"
	}
}

// PromptGroupForMethod 将具体三态提权方法投影至所属口令认证域：
// sudo/doas 归属 PromptGroupUser，su 归属 PromptGroupTarget，其余无效值返回 PromptGroupUnknown。
func PromptGroupForMethod(m ports.PrivilegeMethod) PromptGroup {
	switch m {
	case ports.PrivilegeMethodSudo, ports.PrivilegeMethodDoas:
		return PromptGroupUser
	case ports.PrivilegeMethodSu:
		return PromptGroupTarget
	default:
		return PromptGroupUnknown
	}
}

// CredentialSources 封装单目标提权口令的四槽来源，按全仓唯一优先序
// RequestRef > PromptMode==Force > NodeRef > TargetHop 登录密码回退 求解生效凭据。
type CredentialSources struct {
	RequestRef algebraic.Option[secret.Ref]
	PromptMode ports.PrivilegePromptMode
	NodeRef    algebraic.Option[secret.Ref]
	TargetHop  plan.HopSpec
}

// EffectiveRef 委托全仓唯一函数 ports.ResolveEffectivePrivilegePasswordRef 求解生效的显式提权凭据引用。
func (s CredentialSources) EffectiveRef() algebraic.Option[secret.Ref] {
	return ports.ResolveEffectivePrivilegePasswordRef(s.RequestRef, s.PromptMode, s.NodeRef)
}

// EffectivePromptMode 返回规范化后的提权交互提示策略（Unset -> OnDemand，越界值 fail-closed -> Deny）。
func (s CredentialSources) EffectivePromptMode() ports.PrivilegePromptMode {
	return s.PromptMode.Effective()
}

// Spec 描述单目标提权口令的四槽来源求解、登录密码自动复用、按需交互询问与批量延迟重试策略。
// 当 Sources.PromptMode 为 PrivilegePromptDeny 时，严格阻断一切即时与延迟交互弹窗（覆盖 DeferPrompt）。
type Spec struct {
	Sources            CredentialSources
	NonInteractive     bool
	AllowLoginFallback bool
	DeferPrompt        bool
	MethodLabel        string
	NodeID             string
	Vault              ports.SecretVault
	Interaction        ports.InteractionPort
	PromptGuard        *conc.CtxMutex
}

// AttemptInput 为单次提权尝试下发权威只读上下文（严禁持有 *secret.SecretBox）。
type AttemptInput struct {
	// LoginFallbackOnly 为 true 表示本次传入的 passBox 仅源自目标跳隐式登录密码回退，
	// 调用方必须通过 ShouldUseBoxForMethod 仅对 sudo/doas 放行，严禁传递给 su。
	LoginFallbackOnly bool
	// WillRetryOnAuth 为 true 表示当前轮次若在命令启动前（!Unretryable）遇到缺密或隐式回退拒密，
	// privpass 将在本调用内自动弹出交互口令并执行后续重试；供调用方抑制中间轮 spill 及协调双端 Relay 试探。
	WillRetryOnAuth bool
}

// AttemptResult 描述单次泛型提权尝试的只读结果，严格隔离“启动前握手缺密/拒密”与“已进入执行不可重试”阶段。
type AttemptResult[T any] struct {
	Value        T
	ProbedMethod ports.PrivilegeMethod
	Unretryable  bool
	Err          error
}

// ExecuteResult 描述泛型提权口令调度与执行后的最终结果：
//   - ErrFromAttempt == true 表示已进入 attempt 回调执行（保留 res.Value 与 firstErr(res.Err, outerErr)；
//     即便 attempt 成功后 Vault.WithSecret/PromptSecret 回调收尾返回 outerErr，也严守 ADR-016 保留 Value
//     且维持 ErrFromAttempt=true，防止调用方把已执行命令误合成为可重试的 OutcomeNotStarted）；
//   - ErrFromAttempt == false 仅表示尚未进入 attempt（如参数非法、缺依赖、PromptGuard 加锁失败、
//     取密/弹窗回调前失败、Force+DeferPrompt 延迟重试）或明确启动前覆写（如 handleLoginVaultUnavailable
//     将缺密覆写为 vaultErr），此时 Value 恒为零值，外层调用方可安全合成启动前终态。
type ExecuteResult[T any] struct {
	Value            T
	Err              error
	ErrFromAttempt   bool
	NeedsPromptRetry bool
	MethodLabel      string
	RetryGroup       PromptGroup
}

// MethodAllowsLoginFallback 报告给定具体提权方法是否验证当前登录用户口令从而允许自动复用登录密码（仅 sudo 与 doas）。
func MethodAllowsLoginFallback(m ports.PrivilegeMethod) bool {
	return m == ports.PrivilegeMethodSudo || m == ports.PrivilegeMethodDoas
}

// PolicyAllowsLoginFallback 报告持久化提权策略在运行期是否可能复用目标跳登录密码（sudo / doas / auto）。
func PolicyAllowsLoginFallback(pol inventory.PrivilegePolicy) bool {
	if !pol.IsValid() {
		return false
	}
	return pol.Method().AllowsLoginPasswordFallback() || pol.Method() == inventory.PrivilegePolicyAuto
}

// ShouldUseBoxForMethod 判定当前借用的口令盒是否允许传递给目标具体提权方法：
// 隐式登录密码回退口令仅限 sudo 与 doas 消费，严禁传递给 su。
func ShouldUseBoxForMethod(method ports.PrivilegeMethod, loginFallbackOnly bool) bool {
	return !loginFallbackOnly || MethodAllowsLoginFallback(method)
}

// LoginFallbackRef 提取目标跳已过 INV-E2 作用域守卫的持久化登录密码引用（含 AuthComposite 嵌套展开）。
func LoginFallbackRef(hop plan.HopSpec) algebraic.Option[secret.Ref] {
	if !hop.IsValid() {
		return algebraic.None[secret.Ref]()
	}
	return inventory.ExtractLoginPasswordRef(hop.Auth())
}

// IsPasswordRequired 报告错误链是否明确指示远端提权在未提供口令前要求输入口令（命令 0 执行）。
func IsPasswordRequired(err error) bool {
	return domi18n.HasErrorID(err, domi18n.KeyPrivPasswordRequired)
}

// IsAuthRejected 报告错误链是否明确指示远端提权拒绝了所提交的口令（命令 0 执行）。
func IsAuthRejected(err error) bool {
	return domi18n.HasErrorID(err, domi18n.KeyPrivAuthRejected)
}

// CanPromptOnDemand 报告当前上下文与策略是否允许在远端要求提权口令时按需交互询问（或延迟聚合提示）：
// 必须非 NonInteractive、生效 PromptMode 非 PrivilegePromptDeny、具备可用交互端口且目标跳未启用 OpenSSH BatchMode。
func CanPromptOnDemand(inter ports.InteractionPort, hop plan.HopSpec, nonInteractive bool, promptMode ports.PrivilegePromptMode) bool {
	if nonInteractive || promptMode.Effective() == ports.PrivilegePromptDeny || inter == nil || !inter.CanInteract() {
		return false
	}
	if hop.IsValid() && hop.Transport().BatchMode() {
		return false
	}
	return true
}

// PromptSecret 构造规范结构化提权口令提示并经 InteractionPort 在同步闭包内借出 *secret.SecretBox（0 明文消费）。
//
//xops:syncclosure
//xops:borrowed
func PromptSecret(
	ctx context.Context,
	inter ports.InteractionPort,
	methodLabel, nodeID string,
	fn func(box *secret.SecretBox) error,
) error {
	if ctx == nil {
		return domi18n.EF(ports.ErrNilContext, domi18n.KeyCommonNilContext)
	}
	if fn == nil {
		return domi18n.EF(ports.ErrNilCallback, domi18n.KeyCommonNilCallback)
	}
	if inter == nil || !inter.CanInteract() {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	label := methodLabel
	if label == "" {
		label = "privilege"
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", label), domi18n.BoundStr("node", nodeID))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        tMsg.Canonical(),
		Prompt:       bMsg.Canonical(),
		Subject:      nodeID,
		TitleMessage: algebraic.Some(tMsg),
		BodyMessage:  algebraic.Some(bMsg),
	})
	if err != nil {
		return err
	}
	return inter.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

// Execute 在 pool.WithLease 之外按全仓唯一四槽优先级驱动提权口令借用、sudo/doas 登录密码自动复用与按需交互重试。
//
//xops:syncclosure
func Execute[T any](
	ctx context.Context,
	spec Spec,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	if ctx == nil {
		return ExecuteResult[T]{MethodLabel: spec.MethodLabel, Err: domi18n.EF(ports.ErrNilContext, domi18n.KeyCommonNilContext)}
	}
	if attempt == nil {
		return ExecuteResult[T]{MethodLabel: spec.MethodLabel, Err: domi18n.EF(ports.ErrNilCallback, domi18n.KeyCommonNilCallback)}
	}
	if spec.NonInteractive {
		res := attempt(nil, AttemptInput{})
		return attemptExecResult(resolveLabel(spec.MethodLabel, res.ProbedMethod), res.Value, res.Err)
	}
	if ref, hasExplicit := spec.Sources.EffectiveRef().Get(); hasExplicit {
		return executeWithExplicitRef(ctx, spec, ref, attempt)
	}
	if spec.Sources.EffectivePromptMode() == ports.PrivilegePromptForce {
		return executeWithForcePrompt(ctx, spec, attempt)
	}
	if spec.AllowLoginFallback && spec.Vault != nil {
		if loginRef, hasLogin := LoginFallbackRef(spec.Sources.TargetHop).Get(); hasLogin {
			return executeWithLoginFallback(ctx, spec, loginRef, attempt)
		}
	}
	return executeWithoutStaticSecret(ctx, spec, attempt)
}

func canImmediatePrompt(spec Spec) bool {
	return !spec.DeferPrompt && CanPromptOnDemand(spec.Interaction, spec.Sources.TargetHop, spec.NonInteractive, spec.Sources.PromptMode)
}

func attemptExecResult[T any](label string, val T, err error) ExecuteResult[T] {
	return ExecuteResult[T]{Value: val, Err: err, ErrFromAttempt: true, MethodLabel: label}
}

func finishScopedAttempt[T any](fallbackLabel string, entered bool, res AttemptResult[T], outerErr error) ExecuteResult[T] {
	label := resolveLabel(fallbackLabel, res.ProbedMethod)
	if !entered {
		return ExecuteResult[T]{MethodLabel: label, Err: outerErr}
	}
	return attemptExecResult(label, res.Value, firstErr(res.Err, outerErr))
}

//xops:syncclosure
func executeWithExplicitRef[T any](
	ctx context.Context,
	spec Spec,
	ref secret.Ref,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	if spec.Vault == nil {
		return ExecuteResult[T]{
			MethodLabel: spec.MethodLabel,
			Err:         domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault")),
		}
	}
	var (
		entered bool
		res     AttemptResult[T]
	)
	vaultErr := spec.Vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		entered = true
		res = attempt(box, AttemptInput{})
		return res.Err
	})
	return finishScopedAttempt(spec.MethodLabel, entered, res, vaultErr)
}

//xops:syncclosure
func executeWithLoginFallback[T any](
	ctx context.Context,
	spec Spec,
	loginRef secret.Ref,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	var (
		entered bool
		res     AttemptResult[T]
	)
	in := AttemptInput{
		LoginFallbackOnly: true,
		WillRetryOnAuth:   canImmediatePrompt(spec),
	}
	vaultErr := spec.Vault.WithSecret(ctx, loginRef, func(box *secret.SecretBox) error {
		entered = true
		res = attempt(box, in)
		return res.Err
	})
	if !entered {
		return handleLoginVaultUnavailable(ctx, spec, vaultErr, attempt)
	}
	label := resolveLabel(spec.MethodLabel, res.ProbedMethod)
	mergedErr := firstErr(res.Err, vaultErr)
	if res.Err != nil && !res.Unretryable && (IsPasswordRequired(res.Err) || IsAuthRejected(res.Err)) {
		return maybePromptOrDefer(ctx, spec, label, res, attempt)
	}
	return attemptExecResult(label, res.Value, mergedErr)
}

// handleLoginVaultUnavailable 处理隐式登录密码回退时凭据库锁定或条目缺失的场景：
// 先以 nil 口令尝试兼容免密 sudoers/root；若远端确实要求口令，交互态按需提示或延迟聚合，
// 非交互或 PrivilegePromptDeny 态按具体提权方式返回最准确错误（覆盖为 vaultErr 时 ErrFromAttempt=false 且零值 Value）。
//
//xops:syncclosure
func handleLoginVaultUnavailable[T any](
	ctx context.Context,
	spec Spec,
	vaultErr error,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	if !errors.Is(vaultErr, ports.ErrVaultLocked) && !errors.Is(vaultErr, ports.ErrSecretNotFound) {
		return ExecuteResult[T]{MethodLabel: spec.MethodLabel, Err: vaultErr}
	}
	res := attempt(nil, AttemptInput{WillRetryOnAuth: canImmediatePrompt(spec)})
	label := resolveLabel(spec.MethodLabel, res.ProbedMethod)
	if res.Err == nil || res.Unretryable || !IsPasswordRequired(res.Err) {
		return attemptExecResult(label, res.Value, res.Err)
	}
	if CanPromptOnDemand(spec.Interaction, spec.Sources.TargetHop, spec.NonInteractive, spec.Sources.PromptMode) {
		return maybePromptOrDefer(ctx, spec, label, res, attempt)
	}
	if !res.ProbedMethod.IsValid() || MethodAllowsLoginFallback(res.ProbedMethod) {
		return ExecuteResult[T]{MethodLabel: label, Err: vaultErr}
	}
	return attemptExecResult(label, res.Value, res.Err)
}

//xops:syncclosure
func executeWithoutStaticSecret[T any](
	ctx context.Context,
	spec Spec,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	res := attempt(nil, AttemptInput{WillRetryOnAuth: canImmediatePrompt(spec)})
	label := resolveLabel(spec.MethodLabel, res.ProbedMethod)
	if res.Err == nil || res.Unretryable || !IsPasswordRequired(res.Err) {
		return attemptExecResult(label, res.Value, res.Err)
	}
	return maybePromptOrDefer(ctx, spec, label, res, attempt)
}

//xops:syncclosure
func maybePromptOrDefer[T any](
	ctx context.Context,
	spec Spec,
	label string,
	res AttemptResult[T],
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	if !CanPromptOnDemand(spec.Interaction, spec.Sources.TargetHop, spec.NonInteractive, spec.Sources.PromptMode) {
		return attemptExecResult(label, res.Value, res.Err)
	}
	if spec.DeferPrompt {
		return ExecuteResult[T]{
			Value:            res.Value,
			Err:              res.Err,
			ErrFromAttempt:   true,
			NeedsPromptRetry: true,
			MethodLabel:      label,
			RetryGroup:       resolveRetryGroup(res.ProbedMethod, label),
		}
	}
	return executeWithPrompt(ctx, spec, label, attempt)
}

// executeWithForcePrompt 处理 PrivilegePromptForce 槽位：无论 DeferPrompt 为 true 或 false，
// 均严格遵守 CanPromptOnDemand（含 Interaction 可用性与目标跳 OpenSSH BatchMode=yes 禁弹窗不变量）；
// 不可交互或启用 BatchMode 时一律失败关闭返回 ErrInteractionUnavailable（0 弹窗）；
// 允许交互且 DeferPrompt=true 时干净标记延迟重试，其余场景立即进入交互口令提示。
//
//xops:syncclosure
func executeWithForcePrompt[T any](
	ctx context.Context,
	spec Spec,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	if !CanPromptOnDemand(spec.Interaction, spec.Sources.TargetHop, spec.NonInteractive, spec.Sources.PromptMode) {
		return ExecuteResult[T]{
			Err:         domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort")),
			MethodLabel: spec.MethodLabel,
		}
	}
	if spec.DeferPrompt {
		return ExecuteResult[T]{
			Err:              domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
			NeedsPromptRetry: true,
			MethodLabel:      spec.MethodLabel,
			RetryGroup:       resolveRetryGroup(ports.PrivilegeMethodInvalid, spec.MethodLabel),
		}
	}
	return executeWithPrompt(ctx, spec, spec.MethodLabel, attempt)
}

// executeWithPrompt 在可选 PromptGuard 保护下仅串行化终端口令读取：
// 经 sync.Once 包装解锁，回调前失败/panic 由 defer 释放，进入 PromptSecret 回调后
// 立即在调用 attempt 之前解锁，避免远端 SSH 执行全程阻塞其他并发节点交互提示。
//
//xops:syncclosure
func executeWithPrompt[T any](
	ctx context.Context,
	spec Spec,
	label string,
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	var unlockOnce sync.Once
	unlock := func() {
		if spec.PromptGuard != nil {
			unlockOnce.Do(spec.PromptGuard.Unlock)
		}
	}
	if spec.PromptGuard != nil {
		if err := spec.PromptGuard.Lock(ctx); err != nil {
			return ExecuteResult[T]{MethodLabel: label, Err: err}
		}
		defer unlock()
	}
	var (
		entered bool
		res     AttemptResult[T]
	)
	promptErr := PromptSecret(ctx, spec.Interaction, label, spec.NodeID, func(box *secret.SecretBox) error {
		unlock()
		entered = true
		res = attempt(box, AttemptInput{})
		return res.Err
	})
	return finishScopedAttempt(label, entered, res, promptErr)
}

func resolveLabel(fallback string, probed ports.PrivilegeMethod) string {
	if probed.IsValid() {
		return probed.String()
	}
	return fallback
}

func resolveRetryGroup(probed ports.PrivilegeMethod, fallbackLabel string) PromptGroup {
	if probed.IsValid() {
		return PromptGroupForMethod(probed)
	}
	switch fallbackLabel {
	case ports.PrivilegeMethodSudo.String(), ports.PrivilegeMethodDoas.String():
		return PromptGroupUser
	case ports.PrivilegeMethodSu.String():
		return PromptGroupTarget
	default:
		return PromptGroupUnknown
	}
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}
