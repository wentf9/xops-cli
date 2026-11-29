package portscheck

import (
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// ValidateDiagnosticRecordFields 校验并规范化诊断记录的级别（1..3）、作用域、可选 TraceID、主机标签与脱敏文本。
func ValidateDiagnosticRecordFields(
	level uint8,
	scope string,
	traceID algebraic.Option[security.TraceID],
	rawHostLabel, rawMessage string,
	baseErr error,
) (hostLabel, message string, err error) {
	if level < DiagnosticLevelMin || level > DiagnosticLevelMax {
		return "", "", domi18n.EF(baseErr, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "level"),
			domi18n.Int("value", int(level)),
			domi18n.Int("min", int(DiagnosticLevelMin)),
			domi18n.Int("max", int(DiagnosticLevelMax)))
	}
	if !IsValidASCIIToken(scope, MaxTokenLen) {
		return "", "", FieldErr(baseErr, "scope")
	}
	if tid, has := traceID.Get(); has && !tid.IsValid() {
		return "", "", FieldErr(baseErr, "trace_id")
	}
	hostLabel, e1 := SanitizeBoundedText(rawHostLabel, MaxTokenLen, true, baseErr)
	message, e2 := SanitizeBoundedText(rawMessage, MaxDetailBytes, false, baseErr)
	if err = FirstErr(e1, e2); err != nil {
		return "", "", err
	}
	return hostLabel, message, nil
}

// ValidateMuxConnInfoFields 校验 ControlMaster 只读元信息快照的全部字段与 ControlPersist 剩余时长一致性。
func ValidateMuxConnInfoFields(
	masterPID uint32,
	ep netaddr.Endpoint,
	user algebraic.Option[option.Username],
	hopCount uint32,
	hopDigest plan.HopDigest,
	uptime, idle algebraic.Duration,
	persist option.ControlPersistSpec,
	persistRemaining algebraic.Option[algebraic.Duration],
	baseErr error,
) error {
	if masterPID == 0 || !ep.IsValid() || !hopDigest.IsValid() {
		return FieldErr(baseErr, "mux_conn_info")
	}
	if hopCount == 0 || hopCount > MaxMuxHopCount {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "hop_count"),
			domi18n.Int("value", int(hopCount)),
			domi18n.Int("min", 1),
			domi18n.Int("max", int(MaxMuxHopCount)))
	}
	if u, has := user.Get(); has && !u.IsValid() {
		return FieldErr(baseErr, "user")
	}
	if uptime.IsNegative() || idle.IsNegative() {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "duration"))
	}
	// Uptime 与 Idle 均取自同一主进程单调时钟，合法快照的空闲时长绝不可超过总运行时长。
	if idle.Std() > uptime.Std() {
		return FieldErr(baseErr, "idle")
	}
	if !IsValidMuxPersist(persist, persistRemaining) {
		return FieldErr(baseErr, "persist_remaining")
	}
	return nil
}

// IsValidMuxPersist 校验 ControlPersist 策略枚举及其可选剩余超时（仅 ControlPersistTimeout 允许非负且不超过总超时的剩余时长）。
func IsValidMuxPersist(persist option.ControlPersistSpec, rem algebraic.Option[algebraic.Duration]) bool {
	if persist.Kind() > option.ControlPersistTimeout {
		return false
	}
	limit, isTimeout := persist.Timeout()
	if persist.Kind() == option.ControlPersistTimeout && (!isTimeout || limit.Std() <= 0) {
		return false
	}
	r, has := rem.Get()
	if !has {
		return true
	}
	return isTimeout && !r.IsNegative() && r.Std() <= limit.Std()
}

// ParseForwardDirectionName 将规范转发方向文本反查为底层编码，未知值返回 (ForwardDirInvalidCode, false)。
func ParseForwardDirectionName(raw string) (uint8, bool) {
	for code := ForwardDirMinValidCode; code <= ForwardDirMaxValidCode; code++ {
		if ForwardDirectionName(code) == raw {
			return code, true
		}
	}
	return ForwardDirInvalidCode, false
}

// ParseOptionalEndpointKindName 将可选端点类型文本（""/"tcp"/"unix"）反查为底层编码。
func ParseOptionalEndpointKindName(raw string) (uint8, bool) {
	if raw == "" {
		return ForwardEndInvalidCode, true
	}
	for code := ForwardEndMinValidCode; code <= ForwardEndMaxValidCode; code++ {
		if ForwardEndpointKindName(code) == raw {
			return code, true
		}
	}
	return ForwardEndInvalidCode, false
}

// ValidateActiveForwardFields 校验活跃转发快照的方向、端点类型、绑定/目标地址与实际绑定地址。
func ValidateActiveForwardFields(
	direction, bindKind, rawBindAddr, targetKind, rawTargetAddr, rawBoundAddr string,
	baseErr error,
) (bindAddr, targetAddr, boundAddr string, err error) {
	dirCode, dirOK := ParseForwardDirectionName(direction)
	bkCode, bkOK := ParseOptionalEndpointKindName(bindKind)
	tkCode, tkOK := ParseOptionalEndpointKindName(targetKind)
	boundAddr, eBound := SanitizeBoundedText(rawBoundAddr, MaxDetailBytes, false, baseErr)
	if !dirOK || !bkOK || !tkOK || eBound != nil {
		return "", "", "", FieldErr(baseErr, "active_forward_snapshot")
	}
	if dirCode == ForwardDirTUNCode {
		b, e1 := SanitizeBoundedText(rawBindAddr, MaxDetailBytes, false, baseErr)
		t, e2 := SanitizeBoundedText(rawTargetAddr, MaxDetailBytes, false, baseErr)
		if bkCode != ForwardEndInvalidCode || tkCode != ForwardEndInvalidCode || FirstErr(e1, e2) != nil {
			return "", "", "", FieldErr(baseErr, "active_forward_snapshot")
		}
		return b, t, boundAddr, nil
	}
	b, t, fErr := ValidateTypedForwardFields(
		dirCode, bkCode, tkCode,
		true, bkCode != ForwardEndInvalidCode, tkCode != ForwardEndInvalidCode,
		rawBindAddr, rawTargetAddr, baseErr,
	)
	if fErr != nil {
		return "", "", "", fErr
	}
	return b, t, boundAddr, nil
}

// IsValidActiveForwardFields 核验 ActiveForwardSnapshot 持久化字段在全部转发变体下的不变量。
func IsValidActiveForwardFields(valid bool, direction, bindKind, bindAddr, targetKind, targetAddr, boundAddr string) bool {
	if !valid || boundAddr == "" {
		return false
	}
	dirCode, dirOK := ParseForwardDirectionName(direction)
	bkCode, bkOK := ParseOptionalEndpointKindName(bindKind)
	tkCode, tkOK := ParseOptionalEndpointKindName(targetKind)
	if !dirOK || !bkOK || !tkOK || bindAddr == "" {
		return false
	}
	if dirCode == ForwardDirTUNCode {
		return targetAddr != "" && bkCode == ForwardEndInvalidCode && tkCode == ForwardEndInvalidCode
	}
	return isValidTypedForwardKinds(dirCode, bkCode, tkCode, bkCode != ForwardEndInvalidCode, tkCode != ForwardEndInvalidCode, targetAddr)
}

// ValidateMuxServeOptions 校验并规范化单实例 ControlMaster 服务选项的全部安全不变量：
//   - HopCount 为 0 时归一为 1，超过 MaxMuxHopCount 拒绝；
//   - 禁用 ForwardAgent 时严禁携带 ForwardAgentBound，启用时绑定目标必须有效且非禁用占位（"none"）；
//   - 可选 NodeID、PlanDigest、User、Persist 与 ForwardBindOptions 均须合法（零值/缺失按可选态放行）。
func ValidateMuxServeOptions(
	rawNodeID string,
	planDigest algebraic.Option[plan.PlanDigest],
	user algebraic.Option[option.Username],
	hopCount uint32,
	persist option.ControlPersistSpec,
	faEnabled bool,
	faBound algebraic.Option[inventory.AgentSpec],
	hasFwdBind, fwdBindValid bool,
	baseErr error,
) (nodeID string, normHops uint32, err error) {
	nodeID, err = SanitizeBoundedText(rawNodeID, MaxTokenLen, true, baseErr)
	if err != nil || strings.ContainsFunc(nodeID, unicode.IsSpace) {
		return "", 0, FieldErr(baseErr, "node_id")
	}
	if pd, ok := planDigest.Get(); ok && !pd.IsValid() {
		return "", 0, FieldErr(baseErr, "plan_digest")
	}
	if u, ok := user.Get(); ok && !u.IsValid() {
		return "", 0, FieldErr(baseErr, "user")
	}
	normHops = PickIf(hopCount == 0, uint32(1), hopCount)
	if normHops > MaxMuxHopCount {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "hop_count"),
			domi18n.Int("value", int(normHops)),
			domi18n.Int("min", 1),
			domi18n.Int("max", int(MaxMuxHopCount)))
	}
	if !IsValidMuxPersist(persist, algebraic.None[algebraic.Duration]()) {
		return "", 0, FieldErr(baseErr, "persist")
	}
	if err := validateMuxServeForwardAgent(faEnabled, faBound, baseErr); err != nil {
		return "", 0, err
	}
	if hasFwdBind && !fwdBindValid {
		return "", 0, FieldErr(baseErr, "forward_bind_options")
	}
	return nodeID, normHops, nil
}

func validateMuxServeForwardAgent(faEnabled bool, faBound algebraic.Option[inventory.AgentSpec], baseErr error) error {
	ag, hasBound := faBound.Get()
	if !hasBound {
		return nil
	}
	if !faEnabled || !ag.IsValid() || strings.EqualFold(strings.TrimSpace(ag.String()), "none") {
		return FieldErr(baseErr, "forward_agent_bound")
	}
	return nil
}

// IsValidMuxServeOptions 核验 MuxServeOptions 的运行时不变量（用于 IsValid 快速守卫）。
func IsValidMuxServeOptions(
	valid bool,
	planDigest algebraic.Option[plan.PlanDigest],
	user algebraic.Option[option.Username],
	hopCount uint32,
	persist option.ControlPersistSpec,
	faEnabled bool,
	faBound algebraic.Option[inventory.AgentSpec],
	hasFwdBind, fwdBindValid bool,
) bool {
	if !valid || hopCount == 0 || hopCount > MaxMuxHopCount || !IsValidMuxPersist(persist, algebraic.None[algebraic.Duration]()) {
		return false
	}
	if pd, ok := planDigest.Get(); ok && !pd.IsValid() {
		return false
	}
	if u, ok := user.Get(); ok && !u.IsValid() {
		return false
	}
	if ag, ok := faBound.Get(); ok && (!faEnabled || !ag.IsValid() || strings.EqualFold(strings.TrimSpace(ag.String()), "none")) {
		return false
	}
	return !hasFwdBind || fwdBindValid
}
