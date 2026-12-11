package ports

import (
	"cmp"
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

type localMeta struct {
	name  string
	size  int64
	mode  fs.FileMode
	valid bool
}

func (m localMeta) ok() bool { return m.valid && m.name != "" && m.size >= 0 }

func (m localMeta) equal(o localMeta) bool { return m.ok() && o.ok() && m == o }

func validateLocalNameSizeFor(name string, size int64, flavor pathalg.LocalPathFlavor) error {
	if err := pathalg.ValidateLocalComponentFor(name, flavor); err != nil {
		return domi18n.WrapS(ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "name"), domi18n.BoundStr("value", name))
	}
	if size < 0 {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "size"))
	}
	return nil
}

type processEnvEntry struct{ key, value string }

func validateProcessArgs(raw []string) ([]string, error) {
	if len(raw) > maxProcessArgs || slices.ContainsFunc(raw, func(a string) bool { return len(a) > maxEnvValBytes || hasForbiddenControl(a) }) {
		return nil, fieldErr(ErrInvalidArgument, "args")
	}
	return cloneSliceNilIfEmpty(raw), nil
}

func validateProcessOpts(wd algebraic.Option[pathalg.LocalDir], to algebraic.Option[algebraic.Duration], mo algebraic.Option[uint64]) (uint64, error) {
	d, hasD := wd.Get()
	t, hasT := to.Get()
	maxOut := mo.OrElse(defaultProcessMaxOutputBytes)
	if (hasD && !d.IsValid()) || (hasT && !t.IsPositive()) || maxOut == 0 || maxOut > maxProcessOutputBytes {
		return 0, fieldErr(ErrInvalidArgument, "process_spec")
	}
	return maxOut, nil
}

func canonicalizeProcessEnv(raw map[string]string) ([]processEnvEntry, error) {
	if len(raw) > maxEnvCount {
		return nil, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "env"), domi18n.Int("count", len(raw)), domi18n.Int("limit", maxEnvCount))
	}
	var out []processEnvEntry
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if v := raw[k]; !isValidASCIIToken(k, maxPortTokenLen) || slices.Contains([]byte(k), '=') || len(v) > maxEnvValBytes || hasForbiddenControl(v) {
			return nil, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "env"), domi18n.BoundStr("value", k))
		}
		out = append(out, processEnvEntry{key: k, value: raw[k]})
	}
	return out, nil
}

func envEntriesToMap(entries []processEnvEntry) map[string]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, kv := range entries {
		out[kv.key] = kv.value
	}
	return out
}

func validateLocalIdentityFields(rawHost, rawUser, rawUID, rawHome string) (host, user, uid, home string, err error) {
	host, e1 := sanitizeBoundedText(rawHost, maxPortDetailBytes, false, ErrInvalidArgument)
	user, e2 := sanitizeBoundedText(rawUser, maxPortTokenLen, false, ErrInvalidArgument)
	uid, e3 := sanitizeBoundedText(rawUID, maxPortTokenLen, true, ErrInvalidArgument)
	home, e4 := sanitizeBoundedText(rawHome, maxPortDetailBytes, false, ErrInvalidArgument)
	return host, user, uid, home, cmp.Or(e1, e2, e3, e4)
}

func readRandomProcessID(entropy io.Reader) (string, error) {
	if entropy == nil {
		return "", domi18n.EF(ErrInvalidProcessInstanceID, domi18n.KeyCommonFieldNil, domi18n.Str("field", "entropy"))
	}
	var raw [processInstanceEntropyBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = domi18n.WrapSentinel(ErrEntropyShortRead, err)
		}
		return "", domi18n.WrapSentinel(ErrInvalidProcessInstanceID, err)
	}
	if raw == ([processInstanceEntropyBytes]byte{}) {
		return "", domi18n.EF(ErrInvalidProcessInstanceID, domi18n.KeyCommonZeroEntropy)
	}
	return hex.EncodeToString(raw[:]), nil
}

func validateProcessInstanceID(raw string) error {
	if len(raw) == 0 || len(raw) > maxProcessInstanceIDLen || !isSafeProcessIDChars(raw) {
		return domi18n.EF(ErrInvalidProcessInstanceID, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "process_instance_id"), domi18n.BoundStr("value", raw))
	}
	if err := pathalg.ValidateLocalComponent(raw + ".lock"); err != nil {
		return domi18n.WrapSentinel(ErrInvalidProcessInstanceID, err)
	}
	return nil
}

func isSafeProcessIDChars(s string) bool {
	return len(s) > 0 && s[0] != '-' && s[0] != '.' && s[len(s)-1] != '.' && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.'
	})
}

func normalizeCrashReconcileOps(scanned, live, dead int, ops []security.OperationID) ([]security.OperationID, error) {
	if scanned < 0 || live < 0 || dead < 0 || live+dead > scanned || slices.ContainsFunc(ops, security.OperationID.IsZero) {
		return nil, fieldErr(ErrInvalidArgument, "crash_reconcile_report")
	}
	cloned := cloneSliceNilIfEmpty(ops)
	slices.SortFunc(cloned, security.OperationID.Compare)
	return slices.CompactFunc(cloned, security.OperationID.Equal), nil
}

func validateJournalRecords(generation uint64, records []fsm.TransferJournalRecord, requireNonEmpty bool, field string) ([]fsm.TransferJournalRecord, error) {
	if generation == 0 || (requireNonEmpty && len(records) == 0) ||
		slices.ContainsFunc(records, func(r fsm.TransferJournalRecord) bool { return !r.IsValid() || r.Generation() != generation }) {
		return nil, fieldErr(ErrInvalidArgument, field)
	}
	return cloneSliceNilIfEmpty(records), nil
}

func isValidAuditEntryFields(
	procValid bool,
	traceID security.TraceID,
	opID security.OperationID,
	risk security.RiskLevel,
	binding security.OperationBinding,
	ts time.Time,
	phase AuditPhase,
	outcome AuditOutcome,
	decision security.DecisionKind,
	durOpt algebraic.Option[algebraic.Duration],
	errorCode string,
) bool {
	dur, hasDur := durOpt.Get()
	phaseOutcomeOK := (phase == AuditPhaseAuthorized && outcome == AuditOutcomePending) ||
		(phase == AuditPhaseDenied && outcome == AuditOutcomeDenied) ||
		(phase == AuditPhaseFinalized && outcome >= AuditOutcomeSucceeded && outcome <= AuditOutcomeUnknown)
	phaseDecisionOK := decision.IsValid() &&
		((phase == AuditPhaseDenied && decision != security.DecisionKindAllow) ||
			((phase == AuditPhaseAuthorized || phase == AuditPhaseFinalized) && decision != security.DecisionKindDeny))
	return procValid && traceID.IsValid() && opID.IsValid() && risk.IsValid() && binding.IsValid() &&
		isValidRFC3339Time(ts) && phaseOutcomeOK && phaseDecisionOK && (!hasDur || !dur.IsNegative()) &&
		(errorCode == "" || isValidASCIIToken(errorCode, maxAuditErrorCodeLen))
}

func validateAuditEntryInput(fieldsValid bool, ts time.Time, rawReason, rawSummary, rawCommand string) (time.Time, string, string, string, error) {
	if !fieldsValid {
		return time.Time{}, "", "", "", fieldErr(ErrInvalidAuditEntry, "audit_entry")
	}
	reason, e2 := sanitizeBoundedText(rawReason, maxPortDetailBytes, true, ErrInvalidAuditEntry)
	summary, e3 := sanitizeBoundedText(rawSummary, maxPortDetailBytes, true, ErrInvalidAuditEntry)
	command, e4 := sanitizeBoundedText(rawCommand, maxAuditCommandBytes, true, ErrInvalidAuditEntry)
	if err := cmp.Or(e2, e3, e4); err != nil {
		return time.Time{}, "", "", "", err
	}
	return ts.UTC().Round(0), reason, summary, command, nil
}

func isValidDurabilityState(valid bool, status fsm.DurabilityStatus, hasRev, revValid bool, detail string) bool {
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
