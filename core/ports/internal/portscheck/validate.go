package portscheck

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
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

// ValidateOpenSSHVirtualHostFields 校验并规范化 OpenSSH 虚拟主机的别名、来源文件、端点、用户、代理与选项层。
func ValidateOpenSSHVirtualHostFields(
	rawAlias, rawSource string,
	endpoint algebraic.Option[netaddr.Endpoint],
	user algebraic.Option[option.Username],
	rawProxy option.ProxyRoute,
	rawLayer option.OptionLayer,
	baseErr error,
) (alias, src string, proxy option.ProxyRoute, layer option.OptionLayer, err error) {
	alias = strings.TrimSpace(rawAlias)
	ep, hasEP := endpoint.Get()
	u, hasU := user.Get()
	if !IsValidASCIIToken(alias, MaxTokenLen) || strings.EqualFold(alias, "none") || (hasEP && !ep.IsValid()) || (hasU && !u.IsValid()) {
		return "", "", nil, Zero[option.OptionLayer](), FieldErr(baseErr, "openssh_virtual_host")
	}
	src, e1 := SanitizeBoundedText(rawSource, MaxDetailBytes, true, baseErr)
	if err = FirstErr(e1, option.ValidateProxyRoute(rawProxy), rawLayer.Validate()); err != nil {
		return "", "", nil, Zero[option.OptionLayer](), domi18n.WrapSentinel(baseErr, err)
	}
	p := PickIf[option.ProxyRoute](rawProxy != nil, rawProxy, option.NewProxyUnset())
	return alias, src, option.ComposeProxyRoute(p, nil), rawLayer.Compose(option.UnsetOptionLayer()), nil
}

// ValidateJournalRecords 校验同代 WAL 记录列表并返回规范防御性副本。
func ValidateJournalRecords(generation uint64, records []fsm.TransferJournalRecord, requireNonEmpty bool, field string, baseErr error) ([]fsm.TransferJournalRecord, error) {
	if generation == 0 || (requireNonEmpty && len(records) == 0) ||
		slices.ContainsFunc(records, func(r fsm.TransferJournalRecord) bool { return !r.IsValid() || r.Generation() != generation }) {
		return nil, FieldErr(baseErr, field)
	}
	return CloneSliceNilIfEmpty(records), nil
}

// NormalizeKnownStores 校验、排序并去重凭据库存储后端名称清单。
func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	if slices.ContainsFunc(raw, func(s string) bool { return !IsValidASCIIToken(s, MaxTokenLen) }) {
		return nil, FieldErr(baseErr, "vault_status")
	}
	stores := CloneSliceNilIfEmpty(raw)
	slices.Sort(stores)
	return slices.Compact(stores), nil
}

// FormatTUNUnitAddr 按 TUN/TAP 模式与单元号格式化 OpenSSH 隧道端点名（如 tun0 / tapany）。
func FormatTUNUnitAddr(isEthernet bool, unit uint32) string {
	p := PickIf(isEthernet, "tap", "tun")
	return PickIf(unit == TUNUnitAny, p+"any", fmt.Sprintf("%s%d", p, unit))
}

// IsValidTUNUnit 判断 TUN/TAP 单元号是否在 [0, 4096] 或 TUNUnitAny 范围内。
func IsValidTUNUnit(u uint32) bool { return u <= MaxTUNUnit || u == TUNUnitAny }

// ValidateShellProbeFields 校验 Shell 探测结果字段并构造对应 LaunchProfile 与脱敏 Banner。
func ValidateShellProbeFields(dialect execution.LaunchDialect, interp execution.Interpreter, osFamily string, stage uint8, rawBanner string, baseErr error) (execution.LaunchProfile, string, error) {
	if !dialect.IsValid() || !interp.IsValid() || (stage != 1 && stage != 2) ||
		(osFamily != "" && !IsValidASCIIToken(osFamily, MaxTokenLen)) {
		return Zero[execution.LaunchProfile](), "", FieldErr(baseErr, "shell_probe_result")
	}
	profile, e1 := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(dialect), Interpreter: interp, Login: execution.LoginModeInherit})
	banner, e2 := SanitizeBoundedText(rawBanner, MaxDetailBytes, true, baseErr)
	if err := FirstErr(e1, e2); err != nil {
		return Zero[execution.LaunchProfile](), "", domi18n.WrapSentinel(baseErr, err)
	}
	return profile, banner, nil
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

// ValidateTypedForwardFields 校验非 TUN 隧道转发规则的端点类别与绑定/目标地址。
func ValidateTypedForwardFields(dir, bindKind, targetKind uint8, dirValid, bindValid, targetValid bool, bindAddr, targetAddr string, baseErr error) (string, string, error) {
	bind, e1 := SanitizeBoundedText(bindAddr, MaxDetailBytes, false, baseErr)
	target, e2 := SanitizeBoundedText(targetAddr, MaxDetailBytes, dir == ForwardDirDynamicCode, baseErr)
	validKinds := PickIf(dir == ForwardDirDynamicCode,
		bindKind == ForwardEndTCPCode && targetKind == ForwardEndInvalidCode && target == "",
		bindValid && targetValid && target != "")
	if !dirValid || dir == ForwardDirTUNCode || FirstErr(e1, e2) != nil || !validKinds {
		return "", "", FieldErr(baseErr, "forward_spec")
	}
	return bind, target, nil
}

// IsValidForwardFields 核验 ForwardSpec 在 TUN / Dynamic / Local-Remote 三类变体下的不变量。
func IsValidForwardFields(valid bool, dir, bindKind, targetKind uint8, dirValid, bindValid, targetValid bool, bindAddr, targetAddr string, hasTUN, tunValid bool) bool {
	if !valid || !dirValid || bindAddr == "" {
		return false
	}
	switch dir {
	case ForwardDirTUNCode:
		return hasTUN && tunValid && targetAddr != "" && bindKind == ForwardEndInvalidCode && targetKind == ForwardEndInvalidCode
	case ForwardDirDynamicCode:
		return !hasTUN && bindKind == ForwardEndTCPCode && targetKind == ForwardEndInvalidCode && targetAddr == ""
	default:
		return !hasTUN && bindValid && targetValid && targetAddr != ""
	}
}

// ValidatePublicKeyFields 校验并克隆 SSH 公钥算法、线缆块与可选注释。
func ValidatePublicKeyFields(algo string, fpValid bool, blob []byte, comment string, baseErr error) ([]byte, string, error) {
	if !IsValidASCIIToken(algo, MaxKeyAlgoBytes) || !fpValid || len(blob) == 0 || len(blob) > MaxWireBlobBytes {
		return nil, "", FieldErr(baseErr, "public_key_info")
	}
	cleanComment, err := SanitizeBoundedText(comment, MaxDetailBytes, true, baseErr)
	if err != nil {
		return nil, "", err
	}
	return bytes.Clone(blob), cleanComment, nil
}

// ValidateSignatureFields 校验并克隆 SSH 数字签名格式与载荷。
func ValidateSignatureFields(format string, blob []byte, baseErr error) ([]byte, error) {
	if !IsValidASCIIToken(format, MaxKeyAlgoBytes) || len(blob) == 0 || len(blob) > MaxWireBlobBytes {
		return nil, FieldErr(baseErr, "signature")
	}
	return bytes.Clone(blob), nil
}

// ValidateSSHFPFields 校验 RFC 4255/6594 SSHFP 算法、摘要类型与长度并克隆摘要字节。
func ValidateSSHFPFields(algo, fpType uint8, digest []byte, baseErr error) ([]byte, error) {
	wantLen := PickIf(fpType == SSHFPTypeSHA1Code, SSHFPSHA1Bytes, PickIf(fpType == SSHFPTypeSHA256Code, SSHFPSHA256Bytes, 0))
	if algo == 0 || wantLen == 0 || len(digest) != wantLen {
		return nil, FieldErr(baseErr, "sshfp_record")
	}
	return bytes.Clone(digest), nil
}

// ValidateRemotePrecond 校验远端写/重命名互斥前置条件（NoClobber 与 ExpectedAnchor 不可同设）。
func ValidateRemotePrecond[A interface{ IsValid() bool }](noClobber bool, anc algebraic.Option[A]) bool {
	a, ok := anc.Get()
	return !ok || (a.IsValid() && !noClobber)
}

// ValidateRemoteStatBase 校验远端对象状态或目录项的通用合法性与可选修改时间。
func ValidateRemoteStatBase(keyValid, typeValid bool, size int64, modTime time.Time, field string, baseErr error) (time.Time, error) {
	if !keyValid || !typeValid || size < 0 {
		return time.Time{}, FieldErr(baseErr, field)
	}
	return NormalizeOptionalModTime(modTime, baseErr)
}

// ValidateVaultStatusFields 校验凭据库状态、存储后端清单、可选诊断说明以及可选解锁模式与提示超时（必须严格正时长）。
func ValidateVaultStatusFields(
	stateValid bool,
	rawStores []string,
	rawDetail string,
	unlockModeSet, unlockModeValid bool,
	promptTimeout algebraic.Option[algebraic.Duration],
	baseErr error,
) ([]string, string, error) {
	detail, e1 := SanitizeBoundedText(rawDetail, MaxDetailBytes, true, baseErr)
	stores, e2 := NormalizeKnownStores(rawStores, baseErr)
	pt, hasPT := promptTimeout.Get()
	optBad := (unlockModeSet && !unlockModeValid) || (hasPT && !pt.IsPositive())
	if !stateValid || optBad || FirstErr(e1, e2) != nil {
		return nil, "", FirstErr(e1, e2, FieldErr(baseErr, "vault_status"))
	}
	return stores, detail, nil
}

// ValidatePTYFields 校验远端 PTY 终端类型与窗口尺寸合法性。
func ValidatePTYFields(term string, sizeValid bool, errInvalidArg, errInvalidTTY error) error {
	switch {
	case !IsValidASCIIToken(term, MaxTokenLen):
		return domi18n.EF(errInvalidArg, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "term"), domi18n.BoundStr("value", term))
	case !sizeValid:
		return domi18n.WrapSentinel(errInvalidArg, errInvalidTTY)
	default:
		return nil
	}
}

// ValidateMuxControlReq 校验多路复用控制动作、套接字路径与转发规格配对约束。
func ValidateMuxControlReq(actionValid, needsFwd, pathValid, hasFwd, fwdValid bool, baseErr error) error {
	if !actionValid || !pathValid || (needsFwd && (!hasFwd || !fwdValid)) || (!needsFwd && hasFwd) {
		return FieldErr(baseErr, "mux_control_request")
	}
	return nil
}

// ValidateAuditEntryInput 校验审计条目全部字段并规范化时间戳与原因文本。
func ValidateAuditEntryInput(fieldsValid bool, ts time.Time, rawReason string, errInvalid error) (time.Time, string, error) {
	reason, e2 := SanitizeBoundedText(rawReason, MaxDetailBytes, true, errInvalid)
	if !fieldsValid || e2 != nil {
		return time.Time{}, "", FirstErr(PickIf[error](fieldsValid, nil, FieldErr(errInvalid, "audit_entry")), e2)
	}
	return ts.UTC().Round(0), reason, nil
}

// ValidatePrivilegeRequestFields 校验远端提权请求参数及可选 RE2 口令提示正则（ADR-018）：
// 仅 su/doas 允许配置非空合法 RE2 PromptPattern（长度 1..256B）；sudo 协议采用随机令牌封套，设置时一律 fail-closed 拒绝。
func ValidatePrivilegeRequestFields(
	methodCode uint8,
	methodValid, cmdValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	baseErr error,
) error {
	u, hasU := targetUser.Get()
	d, hasD := timeout.Get()
	if !methodValid || !cmdValid || (hasU && !u.IsValid()) || (hasD && !d.IsPositive()) {
		return FieldErr(baseErr, "privilege_request")
	}
	if pat, hasP := promptPattern.Get(); hasP {
		if methodCode == PrivilegeMethodSudoCode {
			return domi18n.EF(baseErr, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
		}
		if len(pat) == 0 || len(pat) > MaxPromptPatternBytes || HasForbiddenControl(pat) {
			return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prompt_pattern"))
		}
		if _, err := regexp.Compile(pat); err != nil {
			return domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
		}
	}
	return nil
}

// IsValidForwardBindGatewayPorts 报告 GatewayPortsMode 是否为合法覆写值：
// 允许 GatewayPortsUnset（不覆写，继承 Forwarder 构造默认）及显式 No/Yes/ClientSpecified，拒绝未知枚举值。
func IsValidForwardBindGatewayPorts(gw option.GatewayPortsMode) bool {
	return gw == option.GatewayPortsUnset || gw.IsSet()
}

// ValidateForwardBindOptions 校验本地隧道转发绑定策略三字段合法性：
// 保留 GatewayPortsUnset（继承适配器默认）及显式 No/Yes/ClientSpecified，
// 拒绝未知枚举值、无效掩码或 0777（0000 全零不可访问套接字）。
func ValidateForwardBindOptions(
	gw option.GatewayPortsMode,
	mask algebraic.Option[option.StreamLocalBindMask],
	baseErr error,
) error {
	if !IsValidForwardBindGatewayPorts(gw) {
		return FieldErr(baseErr, "gateway_ports")
	}
	if !IsValidForwardBindMask(mask) {
		return FieldErr(baseErr, "stream_local_bind_mask")
	}
	return nil
}

// IsValidForwardBindMask 报告可选 StreamLocalBindMask 是否合法且不产出 0000 全零套接字权限位。
func IsValidForwardBindMask(mask algebraic.Option[option.StreamLocalBindMask]) bool {
	m, ok := mask.Get()
	return !ok || (m.IsValid() && (^m.Value()&0o777) != 0)
}
