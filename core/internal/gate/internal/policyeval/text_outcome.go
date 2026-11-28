package policyeval

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

// Zero 返回类型 T 的零值。
func Zero[T any]() (z T) { return z }

// ValidOrZero 当 ok 为 true 时返回 v，否则返回 T 的零值。
func ValidOrZero[T any](ok bool, v T) (z T) {
	if ok {
		return v
	}
	return z
}

// IsValidRFC3339Time 校验时间戳非零且 UTC 年份落在 [1, 9999] 内。
func IsValidRFC3339Time(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	y := t.UTC().Year()
	return y >= 1 && y <= 9999
}

// OptInvalid 报告非空 Option 内部值是否无效。
func OptInvalid[T interface{ IsValid() bool }](opt algebraic.Option[T]) bool {
	v, ok := opt.Get()
	return ok && !v.IsValid()
}

// SanitizeReason 对审批与审计说明文本脱敏、去首尾空白并按 UTF-8 边界截断。
func SanitizeReason(raw, fallback string) string {
	cleaned := strings.TrimSpace(security.SanitizePromptText(raw))
	if cleaned == "" {
		return fallback
	}
	return TruncateUTF8(cleaned, MaxReasonBytes)
}

// TruncateUTF8 在不超过 maxBytes 字节的前提下沿 UTF-8 码点边界安全截断字符串。
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// NormalizeAuditErrorCode 将领域执行结果码规范化为满足 ports.NewAuditEntry 约束（可打印非空 ASCII 0x21..0x7E，
// 最长 64 字节）的安全错误码，避免 128 字节合法领域 OutcomeUnknown.Code() 触发审计条目构造失败或误熔断。
func NormalizeAuditErrorCode(raw, fallback string) string {
	if raw == "" {
		return fallback
	}
	var buf [MaxAuditErrorCodeLen]byte
	n := 0
	for i := 0; i < len(raw) && n < MaxAuditErrorCodeLen; i++ {
		if b := raw[i]; b >= 0x21 && b <= 0x7E {
			buf[n] = b
			n++
		}
	}
	if n == 0 {
		return fallback
	}
	return string(buf[:n])
}

// UnionPaths 执行单调去重路径并集（INV-E3 / ADR-014）：始终将 Binding 绑定路径与调用方附加路径一并纳入护栏求值，
// 杜绝通过传入良性显式 Paths 掩盖 Binding 内受保护路径的裂脑绕过。
func UnionPaths(bound, explicit []string) []string {
	total := len(bound) + len(explicit)
	if total == 0 {
		return nil
	}
	seen := make(map[string]struct{}, total)
	out := make([]string, 0, total)
	for _, group := range [2][]string{bound, explicit} {
		for _, p := range group {
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// BuildScopeSummary 生成脱敏并按 UTF-8 截断的审批与审计作用域摘要。
func BuildScopeSummary(raw string, b security.OperationBinding) string {
	clean := SanitizeReason(raw, "")
	if clean != "" {
		return TruncateUTF8(clean, MaxSummaryBytes)
	}
	node := b.NodeID()
	if node == "" {
		node = "global"
	}
	return TruncateUTF8(b.Tool()+"."+b.Action()+" capability="+b.Capability().String()+" node="+node, MaxSummaryBytes)
}

// AlignIDsWithOperationStream 校验并对齐显式 TraceID/OperationID/审批信封 ID 与 OperationStream 的一致性。
func AlignIDsWithOperationStream(
	tid algebraic.Option[security.TraceID],
	opID algebraic.Option[security.OperationID],
	envOpID algebraic.Option[security.OperationID],
	opStream *events.OperationStream,
	errInvalidRequest, errApprovalMismatch error,
) (algebraic.Option[security.TraceID], algebraic.Option[security.OperationID], error) {
	noneT, noneO := algebraic.None[security.TraceID](), algebraic.None[security.OperationID]()
	if opStream.IsClosed() {
		return noneT, noneO, domi18n.EF(errInvalidRequest, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "operation_stream"))
	}
	streamTID, streamOpID := opStream.TraceID(), opStream.OperationID()
	if !streamTID.IsValid() || !streamOpID.IsValid() {
		return noneT, noneO, domi18n.EF(errInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "operation_stream"))
	}
	if explicitT, ok := tid.Get(); ok && !explicitT.Equal(streamTID) {
		return noneT, noneO, domi18n.EF(errInvalidRequest, domi18n.KeyCommonMismatch, domi18n.Str("field", "trace_id"), domi18n.Str("expected", streamTID.String()), domi18n.Str("actual", explicitT.String()))
	}
	if explicitO, ok := opID.Get(); ok && !explicitO.Equal(streamOpID) {
		return noneT, noneO, domi18n.EF(errInvalidRequest, domi18n.KeyCommonMismatch, domi18n.Str("field", "operation_id"), domi18n.Str("expected", streamOpID.String()), domi18n.Str("actual", explicitO.String()))
	}
	if eOp, ok := envOpID.Get(); ok && !eOp.Equal(streamOpID) {
		return noneT, noneO, domi18n.WrapS(errInvalidRequest, errApprovalMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "envelope.operation_id"), domi18n.Str("expected", streamOpID.String()), domi18n.Str("actual", eOp.String()))
	}
	return algebraic.Some(streamTID), algebraic.Some(streamOpID), nil
}

// OutcomeRecorder 维护单次授权调用期内由回调显式上报的执行结果（支持并发只增不降：OutcomeUnknown 不可逆）。
type OutcomeRecorder struct {
	mu      sync.Mutex
	outcome execution.ExecutionOutcome
}

// Record 记录合法执行结果；一旦已记录 OutcomeUnknown 则不可被后续结果降级覆盖（INV-C6 / ADR-016）。
func (r *OutcomeRecorder) Record(out execution.ExecutionOutcome, errInvalid error) error {
	if r == nil || out == nil || !out.IsValid() {
		return errInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outcome != nil && r.outcome.Kind() == execution.OutcomeKindUnknown {
		return nil
	}
	r.outcome = out
	return nil
}

// Load 读取已记录的执行结果快照。
func (r *OutcomeRecorder) Load() execution.ExecutionOutcome {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	out := r.outcome
	r.mu.Unlock()
	return out
}

// AbortSentinels 携带门控层终态分类所需的不可变哨兵错误集合。
type AbortSentinels struct {
	Panicked       error
	Aborted        error
	Halted         error
	ScopeEscalated error
}

// ApprovalDecisionKind 按是否经由审批挑战返回对应的审计决策类别。
func ApprovalDecisionKind(viaChallenge bool) security.DecisionKind {
	if viaChallenge {
		return security.DecisionKindNeedApproval
	}
	return security.DecisionKindAllow
}

// EnsureAuditPostWriteError 将终态审计落盘失败规范化为带 OperationID 的 *ports.AuditPostWriteError。
func EnsureAuditPostWriteError(opID security.OperationID, writeErr error) error {
	if pw, ok := errors.AsType[*ports.AuditPostWriteError](writeErr); ok && pw.IsValid() {
		return writeErr
	}
	pw, err := ports.NewAuditPostWriteError(opID, writeErr)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrAuditPostWrite, writeErr)
	}
	return pw
}

// SelectEffectiveOutcome 合并回调上报结果与错误链携带结果，保证 OutcomeUnknown 拥有最高不可逆优先级。
func SelectEffectiveOutcome(recorded, fromErr execution.ExecutionOutcome) execution.ExecutionOutcome {
	if fromErr != nil && fromErr.IsValid() && fromErr.Kind() == execution.OutcomeKindUnknown {
		return fromErr
	}
	if recorded != nil && recorded.IsValid() && recorded.Kind() == execution.OutcomeKindUnknown {
		return recorded
	}
	if fromErr != nil && fromErr.IsValid() {
		return fromErr
	}
	if recorded != nil && recorded.IsValid() {
		return recorded
	}
	return nil
}

// ClassifyFinalAuditOutcome 通过穷尽 ExecutionOutcome 封闭和类型映射终态审计结果，
// 严禁将 *execution.OutcomeUnknown 降级为 AuditOutcomeFailed（INV-C6 / ADR-016）。
func ClassifyFinalAuditOutcome(out execution.ExecutionOutcome, runErr error, s AbortSentinels) (ports.AuditOutcome, string, string) {
	if out != nil {
		return classifyTypedOutcome(out, runErr)
	}
	if runErr == nil {
		return ports.AuditOutcomeSucceeded, "", "operation succeeded"
	}
	switch {
	case errors.Is(runErr, s.Panicked):
		return ports.AuditOutcomeFailed, "operation_panicked", SanitizeReason(runErr.Error(), "operation panicked")
	case errors.Is(runErr, s.Aborted):
		return ports.AuditOutcomeCanceled, "operation_aborted", SanitizeReason(runErr.Error(), "operation aborted")
	case errors.Is(runErr, s.Halted):
		return ports.AuditOutcomeCanceled, "gate_halted", SanitizeReason(runErr.Error(), "gate halted")
	case errors.Is(runErr, s.ScopeEscalated):
		return ports.AuditOutcomeEscalated, "scope_escalated", SanitizeReason(runErr.Error(), "scope escalated")
	case isContextCancelErr(runErr):
		return ports.AuditOutcomeCanceled, "context_canceled", SanitizeReason(runErr.Error(), "context canceled")
	default:
		return ports.AuditOutcomeFailed, "operation_failed", SanitizeReason(runErr.Error(), "operation failed")
	}
}

func classifyTypedOutcome(out execution.ExecutionOutcome, runErr error) (ports.AuditOutcome, string, string) {
	switch v := out.(type) {
	case *execution.OutcomeUnknown:
		code := NormalizeAuditErrorCode(v.Code(), "outcome_unknown")
		return ports.AuditOutcomeUnknown, code, SanitizeReason(v.Reason(), "execution outcome unknown")
	case *execution.OutcomeCompleted:
		return classifyCompletedOutcome(v, runErr)
	case *execution.OutcomeNotStarted:
		return classifyNotStartedOutcome(v, runErr)
	default:
		return ports.AuditOutcomeFailed, "invalid_outcome", "unexpected execution outcome variant"
	}
}

func classifyCompletedOutcome(v *execution.OutcomeCompleted, runErr error) (ports.AuditOutcome, string, string) {
	if v.Succeeded() && runErr == nil {
		return ports.AuditOutcomeSucceeded, "", "operation completed"
	}
	if isContextCancelErr(runErr) {
		return ports.AuditOutcomeCanceled, "context_canceled", SanitizeReason(runErr.Error(), "context canceled")
	}
	if runErr != nil {
		return ports.AuditOutcomeFailed, "operation_failed", SanitizeReason(runErr.Error(), "operation failed")
	}
	return ports.AuditOutcomeFailed, "non_zero_exit", "operation completed with non-zero status"
}

func classifyNotStartedOutcome(v *execution.OutcomeNotStarted, runErr error) (ports.AuditOutcome, string, string) {
	code := NormalizeAuditErrorCode(v.Code(), "not_started")
	if isContextCancelErr(runErr) {
		return ports.AuditOutcomeCanceled, code, SanitizeReason(v.Reason(), "operation not started (canceled)")
	}
	return ports.AuditOutcomeFailed, code, SanitizeReason(v.Reason(), "operation not started")
}

func isContextCancelErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// JoinRunAndAuditErr 合并业务错误与终态审计错误。
func JoinRunAndAuditErr(runErr, auditErr error) error {
	if runErr == nil {
		return auditErr
	}
	if auditErr == nil {
		return runErr
	}
	return errors.Join(runErr, auditErr)
}
