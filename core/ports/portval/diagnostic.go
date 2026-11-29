package portval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// 诊断记录的合法级别上下界常量（对应 OpenSSH -v / -vv / -vvv，ADR-019 C3）。
const (
	DiagnosticLevelMin uint8 = pc.DiagnosticLevelMin
	DiagnosticLevelMax uint8 = pc.DiagnosticLevelMax
)

// DiagnosticRecordSpec 是构造不可变 DiagnosticRecord 的显式入参规格（ADR-019 C3）；
// Message 须为经脱敏的规范英文诊断文本，严禁包含任何明文口令、私钥或 Bearer Token。
type DiagnosticRecordSpec struct {
	Level     uint8                              `json:"level"`
	Scope     string                             `json:"scope"`
	TraceID   algebraic.Option[security.TraceID] `json:"trace_id,omitzero"`
	HostLabel string                             `json:"host_label,omitzero"`
	Message   string                             `json:"message"`
}

// DiagnosticRecord 表示面向 DiagnosticSink.Emit 的单条脱敏诊断输出记录；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type DiagnosticRecord struct {
	s     DiagnosticRecordSpec
	valid bool
}

// NewDiagnosticRecord 校验诊断级别（1..3）、作用域标识、可选 TraceID、可选主机标签与脱敏正文并构造不可变记录。
func NewDiagnosticRecord(spec DiagnosticRecordSpec) (DiagnosticRecord, error) {
	hostLabel, msg, err := pc.ValidateDiagnosticRecordFields(spec.Level, spec.Scope, spec.TraceID, spec.HostLabel, spec.Message, ErrInvalidArgument)
	if err != nil {
		return DiagnosticRecord{}, err
	}
	spec.HostLabel, spec.Message = hostLabel, msg
	return DiagnosticRecord{s: spec, valid: true}, nil
}

func (r DiagnosticRecord) IsValid() bool {
	tid, hasTID := r.s.TraceID.Get()
	return r.valid && r.s.Level >= DiagnosticLevelMin && r.s.Level <= DiagnosticLevelMax &&
		r.s.Scope != "" && r.s.Message != "" && (!hasTID || tid.IsValid())
}
func (r DiagnosticRecord) IsZero() bool    { return !r.IsValid() }
func (r DiagnosticRecord) Level() uint8    { return pc.OrZero(r.IsValid(), r.s.Level) }
func (r DiagnosticRecord) Scope() string   { return pc.OrZero(r.IsValid(), r.s.Scope) }
func (r DiagnosticRecord) Message() string { return pc.OrZero(r.IsValid(), r.s.Message) }
func (r DiagnosticRecord) HostLabel() string {
	return pc.OrZero(r.IsValid(), r.s.HostLabel)
}
func (r DiagnosticRecord) TraceID() algebraic.Option[security.TraceID] {
	return pc.OrZero(r.IsValid(), r.s.TraceID)
}
func (r DiagnosticRecord) Equal(o DiagnosticRecord) bool {
	return r.IsValid() && o.IsValid() && r.s.Level == o.s.Level && r.s.Scope == o.s.Scope &&
		pc.OptEqualFunc(r.s.TraceID, o.s.TraceID, security.TraceID.Equal) &&
		r.s.HostLabel == o.s.HostLabel && r.s.Message == o.s.Message
}
func (r DiagnosticRecord) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *DiagnosticRecord) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewDiagnosticRecord) }
