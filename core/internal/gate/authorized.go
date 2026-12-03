package gate

import (
	"context"
	"runtime/debug"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
)

// Authorized 是由 core/internal/gate 物理独占定义与签发的编译期强类型能力证明（ADR-008 / RFC §3.1）。
//
// 不变式与防绕过机制：
//   - 全字段未导出且标注 //xops:opaque 与 //xops:failclosed，全仓任何外部包均无法构造有效实例；
//   - 同时内置正向有效门控 valid bool 与吊销原子标志 revoked *atomic.Bool：零值恒无效且已吊销；
//   - 退出 WithAuthorized 回调或 Gate 进入 Halted 熔断态的瞬间立即置 revoked=true，
//     阻断借用句柄在作用域外或熔断后的任何残留消费；
//   - 仅当类型参数 C 为具体幻影能力（CapInspect..CapMutate）且与 binding.Capability() 一致时有效，
//     擦除接口类型 Authorized[security.Capability] 恒失败关闭。
//
//xops:opaque
//xops:failclosed
type Authorized[C security.Capability] struct {
	traceID  security.TraceID
	opID     security.OperationID
	binding  security.OperationBinding
	profile  PolicyProfileKind
	risk     security.RiskLevel
	decision security.DecisionKind
	owner    Authorizer
	recorder *outcomeRecorder
	valid    bool         // 正向有效门控（零值恒无效，兼容 failclosed 对 atomic.Bool 检查）
	revoked  *atomic.Bool // 退出回调或 Gate 进入 Halted 熔断态立即置 true
}

// IsValid 报告能力证明是否经合法签发、未吊销、能力类型具体匹配且全部核心标识有效。
func (a Authorized[C]) IsValid() bool {
	capKind := security.CapabilityKindOf[C]()
	return a.valid && a.revoked != nil && !a.revoked.Load() &&
		capKind.IsValid() && a.traceID.IsValid() && a.opID.IsValid() &&
		a.binding.IsValid() && a.binding.Capability() == capKind &&
		a.profile.IsValid() && a.risk.IsValid()
}

// IsZero 报告能力证明是否为未初始化零值。
func (a Authorized[C]) IsZero() bool { return !a.valid || a.revoked == nil }

// IsRevoked 报告能力证明是否已吊销或未初始化（零值失败关闭返回 true）。
func (a Authorized[C]) IsRevoked() bool { return !a.valid || a.revoked == nil || a.revoked.Load() }

// Validate 以地道 Go error 形式核验当前能力证明是否仍处于活跃有效态，供用例服务与连接池边界调用。
func (a Authorized[C]) Validate() error {
	if !a.valid || a.revoked == nil {
		return ErrInvalidPermit
	}
	if a.revoked.Load() {
		return ErrPermitRevoked
	}
	if !a.IsValid() {
		return ErrInvalidPermit
	}
	return nil
}

// Capability 返回与当前能力证明强绑定的运行期能力类别；无效或已吊销时返回 CapabilityInvalid。
func (a Authorized[C]) Capability() security.CapabilityKind {
	if !a.IsValid() {
		return security.CapabilityInvalid
	}
	return a.binding.Capability()
}

// TraceID / OperationID / Binding 返回当前授权操作绑定的只读标识与规范快照；无效或已吊销时返回零值。
func (a Authorized[C]) TraceID() security.TraceID {
	return policyeval.ValidOrZero(a.IsValid(), a.traceID)
}
func (a Authorized[C]) OperationID() security.OperationID {
	return policyeval.ValidOrZero(a.IsValid(), a.opID)
}
func (a Authorized[C]) Binding() security.OperationBinding {
	return policyeval.ValidOrZero(a.IsValid(), a.binding)
}

// Profile / Risk / Decision 返回签发本证明时的策略配置档、最终风险等级与最终授权决策类别；
// 无效或已吊销时返回失败关闭零值（Decision 返回 DecisionKindDeny）。
func (a Authorized[C]) Profile() PolicyProfileKind {
	return policyeval.ValidOrZero(a.IsValid(), a.profile)
}
func (a Authorized[C]) Risk() security.RiskLevel {
	return policyeval.ValidOrZero(a.IsValid(), a.risk)
}
func (a Authorized[C]) Decision() security.DecisionKind {
	return policyeval.ValidOrZero(a.IsValid(), a.decision)
}

// Baseline 将活跃未吊销的能力证明投影为不可变纯值基线快照 AuthorizedBaseline，
// 仅保留策略配置档、护栏策略、操作绑定、最终风险与授权决策（不暴露 revoked 指针或 Authorizer，零借用逃逸）；
// 当证明无效、已吊销、底层策略无效或决策为 Deny 时严格失败关闭返回零值无效基线。
func (a Authorized[C]) Baseline() AuthorizedBaseline {
	if !a.IsValid() || a.owner == nil {
		return AuthorizedBaseline{}
	}
	pol := a.owner.Policy()
	dec := a.Decision()
	if !pol.IsValid() || !dec.IsValid() || dec == security.DecisionKindDeny {
		return AuthorizedBaseline{}
	}
	return AuthorizedBaseline{
		profile:  a.Profile(),
		policy:   pol,
		binding:  a.Binding(),
		risk:     a.Risk(),
		decision: dec,
		valid:    true,
	}
}

// ReportOutcome 允许受权回调向 WithAuthorized 上报强类型 execution.ExecutionOutcome，
// 确保 *execution.OutcomeUnknown 在终态审计中严格映射为 ports.AuditOutcomeUnknown（严禁降级）。
func (a Authorized[C]) ReportOutcome(outcome execution.ExecutionOutcome) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return a.recorder.record(outcome)
}

// WithSubAudit 在当前已获批的能力证明作用域内，为批次子操作（如批量 -O forward/cancel 的逐条提交或 LIFO 回滚）
// 独立执行 Stage(+subOpID) -> Audit(Authorized) -> fn -> Audit(Finalized) -> Unstage(-subOpID) 同步 Fail-Closed 审计落盘，
// 共享外层 TraceID 并复用已获批决策（零重复审批）；证明失效/吊销、门控熔断或能力不匹配时严格失败关闭。
//
//xops:syncclosure
func (a Authorized[C]) WithSubAudit(
	ctx context.Context,
	subBinding security.OperationBinding,
	reason string,
	fn func(ctx context.Context) error,
) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.owner == nil {
		return ErrInvalidPermit
	}
	capKind := security.CapabilityKindOf[C]()
	if !subBinding.IsValid() || subBinding.Capability() != capKind {
		return ErrCapabilityMismatch
	}
	return a.owner.runSubAudit(ctx, a.traceID, a.risk, a.decision, subBinding, reason, fn)
}

// Authorizer 定义物理封闭于 core/internal/gate 的能力门控授权器抽象（RFC §3.1），
// 供用例服务与 MCP 运行时以接口依赖注入，同时由 Go 包可见性彻底封死外部伪造实现。
type Authorizer interface {
	// IsHalted 报告底层门控是否已进入不可逆 Halted 熔断态。
	IsHalted() bool
	// Profile 返回底层门控绑定的策略配置档。
	Profile() PolicyProfileKind
	// Policy 返回底层门控绑定的不可变护栏策略只读副本。
	Policy() GuardrailPolicy
	// MatchesBlockedCommands 判定命令文本切片是否命中策略命令黑名单（未初始化或已熔断时失败关闭返回 true）。
	MatchesBlockedCommands(commandTexts []string) bool

	evaluateAndAudit(ctx context.Context, req rawGateRequest) (issuedPermit, error)
	finalizeAudit(ctx context.Context, permit issuedPermit, runErr error) error
	//xops:syncclosure
	runSubAudit(ctx context.Context, traceID security.TraceID, risk security.RiskLevel, decision security.DecisionKind, binding security.OperationBinding, reason string, fn func(context.Context) error) error
	isHalted() bool
}

// WithAuthorized 是全仓唯一签发强类型能力证明 Authorized[C] 的包级泛型作用域门控函数（ADR-008 / RFC §3.1）。
//
// 执行契约（Plan §4.4 / ADR-011）：
//  1. 严格失败关闭校验：拒绝 nil ctx、nil/typed-nil Authorizer、nil run、无效请求、
//     擦除接口类型参数 C=security.Capability 与能力不匹配；
//  2. 严格按 Stage(+opID) -> Audit(Authorized) -> run(opCtx, auth) -> Audit(Finalized) -> Unstage(-opID) 推进；
//  3. 无论正常返回、错误、上下文取消、panic 还是 runtime.Goexit，退出前均立即吊销 auth 并闭合终态审计，
//     实现进程内零孤儿审计记录；panic 在完成吊销与终态审计后原样继续向上传播；
//  4. 标注 //xops:syncclosure 与 //xops:borrowed，由 xopsvet/linearlease 在编译期静态阻断 auth 逃逸闭包；
//  5. 严禁注入 trace.LeaseScope（该作用域仅归属 core/internal/pool，遵循 ADR-009 嵌套序）。
//
//xops:syncclosure
//xops:borrowed
func WithAuthorized[C security.Capability](
	ctx context.Context,
	g Authorizer,
	req GateRequest[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	if err := validateWithAuthorizedInputs(ctx, g, req, run); err != nil {
		return err
	}
	permit, err := g.evaluateAndAudit(ctx, req.raw)
	if err != nil {
		return err
	}
	opCtx, traceErr := trace.WithTrace(ctx, permit.traceID, permit.opID)
	if traceErr != nil {
		permit.revoke()
		return g.finalizeAudit(ctx, permit, traceErr)
	}
	auth := Authorized[C]{
		traceID:  permit.traceID,
		opID:     permit.opID,
		binding:  permit.binding,
		profile:  permit.profile,
		risk:     permit.risk,
		decision: permit.decision,
		owner:    g,
		recorder: permit.recorder,
		valid:    true,
		revoked:  permit.revoked,
	}
	return executeAuthorizedScope(ctx, opCtx, g, permit, auth, run)
}

func validateWithAuthorizedInputs[C security.Capability](
	ctx context.Context,
	g Authorizer,
	req GateRequest[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	if ctx == nil {
		return ErrNilContext
	}
	if g == nil {
		return ErrNilAuthorizer
	}
	if run == nil {
		return ErrNilCallback
	}
	capKind := security.CapabilityKindOf[C]()
	if !capKind.IsValid() {
		return domi18n.EF(ErrCapabilityMismatch, domi18n.KeyGateAbstractCapability)
	}
	if !req.IsValid() {
		return ErrInvalidRequest
	}
	if req.raw.capKind != capKind || req.raw.binding.Capability() != capKind {
		return domi18n.EF(ErrCapabilityMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "capability"), domi18n.Str("expected", capKind.String()), domi18n.Str("actual", req.raw.binding.Capability().String()))
	}
	return nil
}

func executeAuthorizedScope[C security.Capability](
	parentCtx context.Context,
	opCtx context.Context,
	g Authorizer,
	permit issuedPermit,
	auth Authorized[C],
	run func(ctx context.Context, auth Authorized[C]) error,
) error {
	completed := false
	defer func() {
		if completed {
			return
		}
		r := recover()
		permit.revoke()
		var abortErr error
		if r != nil {
			abortErr = newOperationPanicError(r, debug.Stack())
		} else {
			abortErr = ErrOperationAborted
		}
		// 异常退场路径同样强制闭合终态审计并触发熔断检查，杜绝孤儿审计记录。
		_ = g.finalizeAudit(parentCtx, permit, abortErr)
		if r != nil {
			panic(r)
		}
	}()
	runErr := run(opCtx, auth)
	completed = true
	permit.revoke()
	return g.finalizeAudit(parentCtx, permit, runErr)
}
