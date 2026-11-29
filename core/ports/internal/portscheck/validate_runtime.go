package portscheck

import (
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// LocalMeta 封装本地文件与目录项共用的已校验基础元数据。
type LocalMeta struct {
	Name  string
	Size  int64
	Mode  fs.FileMode
	Valid bool
}

// OK 报告 LocalMeta 是否有效。
func (m LocalMeta) OK() bool { return m.Valid && m.Name != "" && m.Size >= 0 }

// Equal 比较两个有效 LocalMeta 是否等价。
func (m LocalMeta) Equal(o LocalMeta) bool { return m.OK() && o.OK() && m == o }

// ValidateLocalNameSize 校验本地单分量文件名与非负字节大小。
func ValidateLocalNameSize(name string, size int64, baseErr error) error {
	if err := pathalg.ValidateLocalComponent(name); err != nil {
		return domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "name"), domi18n.BoundStr("value", name))
	}
	return PickIf[error](size < 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "size")), nil)
}

// ProcessEnvEntry 存储按字典序规范化后的子进程环境变量键值对。
type ProcessEnvEntry struct{ Key, Value string }

// ValidateProcessArgs 校验子进程参数向量数量与字符合法性并防御性克隆。
func ValidateProcessArgs(raw []string, baseErr error) ([]string, error) {
	if len(raw) > MaxProcessArgs || slices.ContainsFunc(raw, func(a string) bool { return len(a) > MaxEnvValBytes || HasForbiddenControl(a) }) {
		return nil, FieldErr(baseErr, "args")
	}
	return CloneSliceNilIfEmpty(raw), nil
}

// ValidateProcessOpts 校验子进程工作目录、可选正时长超时与输出字节上限。
func ValidateProcessOpts(wd algebraic.Option[pathalg.LocalDir], to algebraic.Option[algebraic.Duration], mo algebraic.Option[uint64], baseErr error) (uint64, error) {
	d, hasD := wd.Get()
	t, hasT := to.Get()
	maxOut := mo.OrElse(DefaultProcessMaxOutputBytes)
	if (hasD && !d.IsValid()) || (hasT && !t.IsPositive()) || maxOut == 0 || maxOut > MaxProcessOutputBytes {
		return 0, FieldErr(baseErr, "process_spec")
	}
	return maxOut, nil
}

// CanonicalizeProcessEnv 校验并按键名字典序规范化子进程环境变量表。
func CanonicalizeProcessEnv(raw map[string]string, baseErr error) ([]ProcessEnvEntry, error) {
	if len(raw) > MaxEnvCount {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "env"), domi18n.Int("count", len(raw)), domi18n.Int("limit", MaxEnvCount))
	}
	var out []ProcessEnvEntry
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if v := raw[k]; !IsValidASCIIToken(k, MaxTokenLen) || slices.Contains([]byte(k), '=') || len(v) > MaxEnvValBytes || HasForbiddenControl(v) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "env"), domi18n.BoundStr("value", k))
		}
		out = append(out, ProcessEnvEntry{Key: k, Value: raw[k]})
	}
	return out, nil
}

// EnvEntriesToMap 将规范化环境变量切片还原为新分配的 map 副本。
func EnvEntriesToMap(entries []ProcessEnvEntry) map[string]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, kv := range entries {
		out[kv.Key] = kv.Value
	}
	return out
}

// ValidateLocalIdentityFields 校验并脱敏本机主机名、用户名、可选 UID 与主目录。
func ValidateLocalIdentityFields(rawHost, rawUser, rawUID, rawHome string, baseErr error) (host, user, uid, home string, err error) {
	host, e1 := SanitizeBoundedText(rawHost, MaxDetailBytes, false, baseErr)
	user, e2 := SanitizeBoundedText(rawUser, MaxTokenLen, false, baseErr)
	uid, e3 := SanitizeBoundedText(rawUID, MaxTokenLen, true, baseErr)
	home, e4 := SanitizeBoundedText(rawHome, MaxDetailBytes, false, baseErr)
	return host, user, uid, home, FirstErr(e1, e2, e3, e4)
}

// ReadRandomProcessID 从显式熵源读取 16 字节非全零随机字节并编码为 32 位小写十六进制标识。
func ReadRandomProcessID(entropy io.Reader, errInvalid, errShortRead error) (string, error) {
	if entropy == nil {
		return "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldNil, domi18n.Str("field", "entropy"))
	}
	var raw [ProcessInstanceEntropyBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = domi18n.WrapSentinel(errShortRead, err)
		}
		return "", domi18n.WrapSentinel(errInvalid, err)
	}
	if raw == ([ProcessInstanceEntropyBytes]byte{}) {
		return "", domi18n.EF(errInvalid, domi18n.KeyCommonZeroEntropy)
	}
	return hex.EncodeToString(raw[:]), nil
}

// ValidateProcessInstanceID 校验 1..64 位安全 ASCII 进程实例标识及其 .lock 单文件名合法性。
func ValidateProcessInstanceID(raw string, errInvalid error) error {
	if len(raw) == 0 || len(raw) > MaxProcessInstanceIDLen || !IsSafeProcessIDChars(raw) {
		return domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "process_instance_id"), domi18n.BoundStr("value", raw))
	}
	if err := pathalg.ValidateLocalComponent(raw + ".lock"); err != nil {
		return domi18n.WrapSentinel(errInvalid, err)
	}
	return nil
}

// IsSafeProcessIDChars 判断字符串是否符合进程实例标识字符集约束。
func IsSafeProcessIDChars(s string) bool {
	return len(s) > 0 && s[0] != '-' && s[0] != '.' && s[len(s)-1] != '.' && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.'
	})
}

// NormalizeCrashReconcileOps 校验崩溃对账计数一致性并排序去重补写操作 ID 列表。
func NormalizeCrashReconcileOps(scanned, live, dead int, ops []security.OperationID, baseErr error) ([]security.OperationID, error) {
	if scanned < 0 || live < 0 || dead < 0 || live+dead > scanned || slices.ContainsFunc(ops, security.OperationID.IsZero) {
		return nil, FieldErr(baseErr, "crash_reconcile_report")
	}
	cloned := CloneSliceNilIfEmpty(ops)
	slices.SortFunc(cloned, security.OperationID.Compare)
	return slices.CompactFunc(cloned, security.OperationID.Equal), nil
}

// ValidateJournalRecords 校验同代 WAL 记录列表并返回规范防御性副本。
func ValidateJournalRecords(generation uint64, records []fsm.TransferJournalRecord, requireNonEmpty bool, field string, baseErr error) ([]fsm.TransferJournalRecord, error) {
	if generation == 0 || (requireNonEmpty && len(records) == 0) ||
		slices.ContainsFunc(records, func(r fsm.TransferJournalRecord) bool { return !r.IsValid() || r.Generation() != generation }) {
		return nil, FieldErr(baseErr, field)
	}
	return CloneSliceNilIfEmpty(records), nil
}

// IsValidAuditEntryFields 统一校验审计条目的核心标识、时间戳、阶段/结果/决策配对、可选耗时与错误码。
func IsValidAuditEntryFields(
	procValid bool,
	traceID security.TraceID,
	opID security.OperationID,
	risk security.RiskLevel,
	binding security.OperationBinding,
	ts time.Time,
	phase, outcome uint8,
	decision security.DecisionKind,
	durOpt algebraic.Option[algebraic.Duration],
	errorCode string,
) bool {
	dur, hasDur := durOpt.Get()
	phaseOutcomeOK := (phase == AuditPhaseAuthorizedCode && outcome == AuditOutcomePendingCode) ||
		(phase == AuditPhaseDeniedCode && outcome == AuditOutcomeDeniedCode) ||
		(phase == AuditPhaseFinalizedCode && outcome >= AuditOutcomeFirstFinalCode && outcome <= AuditOutcomeLastFinalCode)
	phaseDecisionOK := decision.IsValid() &&
		((phase == AuditPhaseDeniedCode && decision != security.DecisionKindAllow) ||
			((phase == AuditPhaseAuthorizedCode || phase == AuditPhaseFinalizedCode) && decision != security.DecisionKindDeny))
	return procValid && traceID.IsValid() && opID.IsValid() && risk.IsValid() && binding.IsValid() &&
		IsValidRFC3339Time(ts) && phaseOutcomeOK && phaseDecisionOK && (!hasDur || !dur.IsNegative()) &&
		(errorCode == "" || IsValidASCIIToken(errorCode, MaxAuditErrorCodeLen))
}

// ValidateAuditEntryInput 校验审计条目全部字段并规范化时间戳与原因文本。
func ValidateAuditEntryInput(fieldsValid bool, ts time.Time, rawReason string, errInvalid error) (time.Time, string, error) {
	reason, e2 := SanitizeBoundedText(rawReason, MaxDetailBytes, true, errInvalid)
	if !fieldsValid || e2 != nil {
		return time.Time{}, "", FirstErr(PickIf[error](fieldsValid, nil, FieldErr(errInvalid, "audit_entry")), e2)
	}
	return ts.UTC().Round(0), reason, nil
}

// IsValidDurabilityState 核验 DurabilityOutcome 的状态与可选版本/说明字段不变量。
func IsValidDurabilityState(valid bool, status fsm.DurabilityStatus, hasRev, revValid bool, detail string) bool {
	switch status {
	case fsm.DurabilityCommitted:
		return valid && hasRev && revValid
	case fsm.DurabilityAppliedNotDurable:
		return valid && detail != "" && (!hasRev || revValid)
	case fsm.DurabilityNotApplied, fsm.DurabilityOutcomeUnknown:
		return valid && !hasRev && (status == fsm.DurabilityNotApplied || detail != "")
	default:
		return false
	}
}
