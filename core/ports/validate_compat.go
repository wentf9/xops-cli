package ports

import (
	"cmp"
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

func validateDiagnosticRecordFields(
	level uint8,
	scope string,
	traceID algebraic.Option[security.TraceID],
	rawHostLabel, rawMessage string,
) (hostLabel, message string, err error) {
	if level < DiagnosticLevelMin || level > DiagnosticLevelMax {
		return "", "", domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "level"),
			domi18n.Int("value", int(level)),
			domi18n.Int("min", int(DiagnosticLevelMin)),
			domi18n.Int("max", int(DiagnosticLevelMax)))
	}
	if !isValidASCIIToken(scope, maxPortTokenLen) {
		return "", "", fieldErr(ErrInvalidArgument, "scope")
	}
	if tid, has := traceID.Get(); has && !tid.IsValid() {
		return "", "", fieldErr(ErrInvalidArgument, "trace_id")
	}
	hostLabel, e1 := sanitizeBoundedText(rawHostLabel, maxPortTokenLen, true, ErrInvalidArgument)
	message, e2 := sanitizeBoundedText(rawMessage, maxPortDetailBytes, false, ErrInvalidArgument)
	if err = cmp.Or(e1, e2); err != nil {
		return "", "", err
	}
	return hostLabel, message, nil
}

func validateMuxConnInfoFields(
	masterPID uint32,
	ep netaddr.Endpoint,
	user algebraic.Option[option.Username],
	hopCount uint32,
	hopDigest plan.HopDigest,
	uptime, idle algebraic.Duration,
	persist option.ControlPersistSpec,
	persistRemaining algebraic.Option[algebraic.Duration],
) error {
	if masterPID == 0 || !ep.IsValid() || !hopDigest.IsValid() {
		return fieldErr(ErrInvalidArgument, "mux_conn_info")
	}
	if hopCount == 0 || hopCount > maxMuxHopCount {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "hop_count"),
			domi18n.Int("value", int(hopCount)),
			domi18n.Int("min", 1),
			domi18n.Int("max", int(maxMuxHopCount)))
	}
	if u, has := user.Get(); has && !u.IsValid() {
		return fieldErr(ErrInvalidArgument, "user")
	}
	if uptime.IsNegative() || idle.IsNegative() {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "duration"))
	}
	if idle.Std() > uptime.Std() {
		return fieldErr(ErrInvalidArgument, "idle")
	}
	if !isValidMuxPersist(persist, persistRemaining) {
		return fieldErr(ErrInvalidArgument, "persist_remaining")
	}
	return nil
}

func isValidMuxPersist(persist option.ControlPersistSpec, rem algebraic.Option[algebraic.Duration]) bool {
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

func parseForwardDirectionName(raw string) (ForwardDirection, bool) {
	for code := ForwardLocal; code <= ForwardTUN; code++ {
		if forwardDirectionName(code) == raw {
			return code, true
		}
	}
	return ForwardDirectionInvalid, false
}

func parseOptionalEndpointKindName(raw string) (ForwardEndpointKind, bool) {
	if raw == "" {
		return ForwardEndpointInvalid, true
	}
	for code := ForwardEndpointTCP; code <= ForwardEndpointUnix; code++ {
		if forwardEndpointKindName(code) == raw {
			return code, true
		}
	}
	return ForwardEndpointInvalid, false
}

func validateActiveForwardFields(
	direction, bindKind, rawBindAddr, targetKind, rawTargetAddr, rawBoundAddr string,
) (bindAddr, targetAddr, boundAddr string, err error) {
	dirCode, dirOK := parseForwardDirectionName(direction)
	bkCode, bkOK := parseOptionalEndpointKindName(bindKind)
	tkCode, tkOK := parseOptionalEndpointKindName(targetKind)
	boundAddr, eBound := sanitizeBoundedText(rawBoundAddr, maxPortDetailBytes, false, ErrInvalidArgument)
	if !dirOK || !bkOK || !tkOK || eBound != nil {
		return "", "", "", fieldErr(ErrInvalidArgument, "active_forward_snapshot")
	}
	if dirCode == ForwardTUN {
		b, e1 := sanitizeBoundedText(rawBindAddr, maxPortDetailBytes, false, ErrInvalidArgument)
		t, e2 := sanitizeBoundedText(rawTargetAddr, maxPortDetailBytes, false, ErrInvalidArgument)
		if bkCode != ForwardEndpointInvalid || tkCode != ForwardEndpointInvalid || cmp.Or(e1, e2) != nil {
			return "", "", "", fieldErr(ErrInvalidArgument, "active_forward_snapshot")
		}
		return b, t, boundAddr, nil
	}
	b, t, fErr := validateTypedForwardFields(dirCode, bkCode, tkCode, rawBindAddr, rawTargetAddr)
	if fErr != nil {
		return "", "", "", fErr
	}
	return b, t, boundAddr, nil
}

func isValidActiveForwardFields(valid bool, direction, bindKind, bindAddr, targetKind, targetAddr, boundAddr string) bool {
	if !valid || boundAddr == "" {
		return false
	}
	dirCode, dirOK := parseForwardDirectionName(direction)
	bkCode, bkOK := parseOptionalEndpointKindName(bindKind)
	tkCode, tkOK := parseOptionalEndpointKindName(targetKind)
	if !dirOK || !bkOK || !tkOK || bindAddr == "" {
		return false
	}
	if dirCode == ForwardTUN {
		return targetAddr != "" && bkCode == ForwardEndpointInvalid && tkCode == ForwardEndpointInvalid
	}
	return isValidTypedForwardKinds(dirCode, bkCode, tkCode, targetAddr)
}

func validateMuxServeOptions(
	rawNodeID string,
	planDigest algebraic.Option[plan.PlanDigest],
	user algebraic.Option[option.Username],
	hopCount uint32,
	persist option.ControlPersistSpec,
	faEnabled bool,
	faBound algebraic.Option[inventory.AgentSpec],
	fx11Enabled, fx11Trusted bool,
	hasFwdBind, fwdBindValid bool,
) (nodeID string, normHops uint32, err error) {
	nodeID, err = sanitizeBoundedText(rawNodeID, maxPortTokenLen, true, ErrInvalidArgument)
	if err != nil || strings.ContainsFunc(nodeID, unicode.IsSpace) {
		return "", 0, fieldErr(ErrInvalidArgument, "node_id")
	}
	if pd, ok := planDigest.Get(); ok && !pd.IsValid() {
		return "", 0, fieldErr(ErrInvalidArgument, "plan_digest")
	}
	if u, ok := user.Get(); ok && !u.IsValid() {
		return "", 0, fieldErr(ErrInvalidArgument, "user")
	}
	normHops = cmp.Or(hopCount, uint32(1))
	if normHops > maxMuxHopCount {
		return "", 0, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "hop_count"),
			domi18n.Int("value", int(normHops)),
			domi18n.Int("min", 1),
			domi18n.Int("max", int(maxMuxHopCount)))
	}
	if !isValidMuxPersist(persist, algebraic.None[algebraic.Duration]()) {
		return "", 0, fieldErr(ErrInvalidArgument, "persist")
	}
	if err := validateMuxServeForwardAgent(faEnabled, faBound); err != nil {
		return "", 0, err
	}
	if !fx11Enabled && fx11Trusted {
		return "", 0, fieldErr(ErrInvalidArgument, "forward_x11_trusted")
	}
	if hasFwdBind && !fwdBindValid {
		return "", 0, fieldErr(ErrInvalidArgument, "forward_bind_options")
	}
	return nodeID, normHops, nil
}

func validateMuxServeForwardAgent(faEnabled bool, faBound algebraic.Option[inventory.AgentSpec]) error {
	ag, hasBound := faBound.Get()
	if !hasBound {
		return nil
	}
	if !faEnabled || !ag.IsValid() || strings.EqualFold(strings.TrimSpace(ag.String()), "none") {
		return fieldErr(ErrInvalidArgument, "forward_agent_bound")
	}
	return nil
}

func isValidMuxServeOptions(
	valid bool,
	planDigest algebraic.Option[plan.PlanDigest],
	user algebraic.Option[option.Username],
	hopCount uint32,
	persist option.ControlPersistSpec,
	faEnabled bool,
	faBound algebraic.Option[inventory.AgentSpec],
	fx11Enabled, fx11Trusted bool,
	hasFwdBind, fwdBindValid bool,
) bool {
	if !valid || hopCount == 0 || hopCount > maxMuxHopCount || !isValidMuxPersist(persist, algebraic.None[algebraic.Duration]()) {
		return false
	}
	if !fx11Enabled && fx11Trusted {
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
