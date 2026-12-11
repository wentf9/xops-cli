package engineutil

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultSystemBusBuffer       = 64
	DefaultOperationStreamBuffer = 64
)

type GuardrailInput struct {
	ApprovalThreshold security.RiskLevel
	NodeOverrides     algebraic.Option[security.NodeOverrides]
	BlockedCommands   algebraic.Option[security.BlockedCommandMatcher]
	BlockedPatterns   []string
	ProtectedRules    []pathalg.ProtectedRule
	ProtectedPatterns []string
	ProtectedPathRisk algebraic.Option[security.RiskLevel]
	ApprovalTTL       algebraic.Option[algebraic.Duration]
	MaxReplayHistory  int
	AuditCommandMode  algebraic.Option[security.AuditCommandMode]
}

func CompileGuardrailPolicy(in GuardrailInput) (gate.GuardrailPolicy, error) {
	rules := append(make([]pathalg.ProtectedRule, 0, len(in.ProtectedRules)+len(in.ProtectedPatterns)), in.ProtectedRules...)
	for _, pat := range in.ProtectedPatterns {
		r, pErr := pathalg.ParseProtectedRule(pat)
		if pErr != nil {
			return algebraic.Zero[gate.GuardrailPolicy](), domi18n.WrapS(
				ErrInvalidConfig,
				pErr,
				domi18n.KeyCommonFieldInvalid,
				domi18n.Str("field", "ProtectedPatterns"),
				domi18n.BoundStr("value", pat),
			)
		}
		rules = append(rules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: in.ApprovalThreshold, NodeOverrides: in.NodeOverrides,
		BlockedCommands: in.BlockedCommands, BlockedPatterns: in.BlockedPatterns,
		ProtectedRules: rules, ProtectedPathRisk: in.ProtectedPathRisk, ApprovalTTL: in.ApprovalTTL,
		MaxReplayHistory: in.MaxReplayHistory, AuditCommandMode: in.AuditCommandMode,
	})
	return pol, WrapCfgFieldErr("GuardrailPolicy", err)
}

func ValidateBaseDeps(clk ports.Clock, ent ports.Entropy, audit ports.AuditSink, bus *events.SystemBus, busBuf int) error {
	if clk == nil || ent == nil || audit == nil {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Clock/Entropy/AuditSink"))
	}
	if (bus != nil && bus.IsClosed()) || busBuf < 0 {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SystemBus/SystemBusBuffer"))
	}
	return nil
}

func ResolveHostTrustDirs(homeDir, khDirOpt algebraic.Option[pathalg.LocalDir], env ports.EnvPort) (homeOpt algebraic.Option[pathalg.LocalDir], khDir pathalg.LocalDir, err error) {
	if home, ok := homeDir.Get(); ok {
		if !home.IsValid() {
			return homeOpt, khDir, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HomeDir"))
		}
		homeOpt = algebraic.Some(home)
	} else if env != nil {
		if id, lErr := env.LookupLocalIdentity(); lErr == nil && id.IsValid() && id.HomeDir() != "" {
			parsed, pErr := pathalg.ParseLocalDir(id.HomeDir())
			if pErr != nil {
				return homeOpt, khDir, WrapCfgFieldErr("Env.LookupLocalIdentity.HomeDir", pErr)
			}
			homeOpt = algebraic.Some(parsed)
		}
	}
	if dir, ok := khDirOpt.Get(); ok {
		if !dir.IsValid() {
			return homeOpt, dir, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "KnownHostsDir"))
		}
		return homeOpt, dir, nil
	}
	home, ok := homeOpt.Get()
	if !ok {
		return homeOpt, khDir, domi18n.EF(ErrInvalidConfig, domi18n.KeyEngineKHDirMissing)
	}
	sshDir, jErr := home.JoinComponent(".ssh")
	return homeOpt, sshDir, WrapCfgFieldErr("~/.ssh", jErr)
}

func OptPosStdDuration(opt algebraic.Option[algebraic.Duration], name string) (time.Duration, error) {
	if d, ok := opt.Get(); ok {
		if !d.IsPositive() {
			return 0, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldPositive, domi18n.Str("field", name))
		}
		return d.Std(), nil
	}
	return 0, nil
}

type PoolLimits struct {
	AcquireBuffer     int
	MaxConns          int
	MaxHandles        int
	TeardownGrace     algebraic.Option[algebraic.Duration]
	IdleTTL           algebraic.Option[algebraic.Duration]
	KeepaliveInterval algebraic.Option[algebraic.Duration]
}

type PoolConfigInput struct {
	Dialer  ports.DialerPort
	Clock   ports.Clock
	Entropy ports.Entropy
	Bus     *events.SystemBus
	Limits  PoolLimits
}

func BuildPoolConfig(in PoolConfigInput) (pool.PoolConfig, error) {
	td, e1 := OptPosStdDuration(in.Limits.TeardownGrace, "PoolTeardownGrace")
	idle, e2 := OptPosStdDuration(in.Limits.IdleTTL, "PoolIdleTTL")
	ka, e3 := OptPosStdDuration(in.Limits.KeepaliveInterval, "PoolKeepaliveInterval")
	if err := errors.Join(e1, e2, e3); err != nil {
		return pool.PoolConfig{}, err
	}
	return pool.PoolConfig{
		Dialer: in.Dialer, Clock: in.Clock, Entropy: in.Entropy, Bus: in.Bus,
		AcquireBuffer: in.Limits.AcquireBuffer, MaxConns: in.Limits.MaxConns, MaxHandles: in.Limits.MaxHandles,
		TeardownGrace: td, IdleTTL: idle, DefaultKeepaliveInterval: ka,
	}, nil
}

func ResolveSystemBus(existing *events.SystemBus, buf int) (*events.SystemBus, bool, error) {
	if existing != nil {
		return existing, false, nil
	}
	if buf == 0 {
		buf = DefaultSystemBusBuffer
	}
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: buf})
	return bus, err == nil, WrapInitErr("SystemBus", err)
}

func NewOperationStream(entropy ports.Entropy, buffer int) (*events.OperationStream, error) {
	if buffer < 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "operation_stream_buffer"))
	}
	if buffer == 0 {
		buffer = DefaultOperationStreamBuffer
	}
	tid, e1 := trace.NewTraceIDFrom(entropy)
	oid, e2 := trace.NewOpIDFrom(entropy)
	if err := errors.Join(e1, e2); err != nil {
		return nil, domi18n.Wrap(err, domi18n.KeyCommonIDGenFailed, domi18n.Str("kind", "TraceID/OperationID"))
	}
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: buffer})
}

func CompileExecCommandPlan(planOpt algebraic.Option[execution.CommandPlan], rawCmd string, args []string, timeout algebraic.Option[algebraic.Duration]) (execution.CommandPlan, error) {
	zeroCP, sources := algebraic.Zero[execution.CommandPlan](), 0
	for _, ok := range [3]bool{planOpt.IsSome(), rawCmd != "", len(args) > 0} {
		if ok {
			sources++
		}
	}
	if sources != 1 {
		return zeroCP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "CommandPlan, Command, CommandArgs"))
	}
	if cp, ok := planOpt.Get(); ok {
		if !cp.IsValid() {
			return zeroCP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
		}
		return cp, nil
	}
	if len(args) > 0 {
		rawCmd = strings.Join(args, " ")
	}
	cp, err := execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: rawCmd, Timeout: timeout})
	if err != nil {
		return zeroCP, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return cp, nil
}

func CompileExecCommandOrIntent(
	planOpt algebraic.Option[execution.CommandPlan],
	intentOpt algebraic.Option[execution.CommandIntent],
	rawCmd string,
	args []string,
	timeout algebraic.Option[algebraic.Duration],
) (execution.CommandPlan, algebraic.Option[execution.CommandIntent], error) {
	zeroCP, zeroIntent := algebraic.Zero[execution.CommandPlan](), algebraic.None[execution.CommandIntent]()
	if intent, hasIntent := intentOpt.Get(); hasIntent {
		if planOpt.IsSome() || rawCmd != "" || len(args) > 0 {
			return zeroCP, zeroIntent, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "CommandPlan, CommandIntent, Command, CommandArgs"))
		}
		if !intent.IsValid() {
			return zeroCP, zeroIntent, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandIntent"))
		}
		return zeroCP, algebraic.Some(intent), nil
	}
	cp, err := CompileExecCommandPlan(planOpt, rawCmd, args, timeout)
	return cp, zeroIntent, err
}

func CompileOptionalExecCommandPlan(
	planOpt algebraic.Option[execution.CommandPlan],
	rawCmd string,
	args []string,
	timeout algebraic.Option[algebraic.Duration],
) (algebraic.Option[execution.CommandPlan], error) {
	if planOpt.IsNone() && rawCmd == "" && len(args) == 0 {
		return algebraic.None[execution.CommandPlan](), nil
	}
	cp, err := CompileExecCommandPlan(planOpt, rawCmd, args, timeout)
	if err != nil {
		return algebraic.None[execution.CommandPlan](), err
	}
	return algebraic.Some(cp), nil
}

func ToAutoTargetNodes(targets []ucinv.ResolvedTarget) ([]ucauto.TargetNode, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	out := make([]ucauto.TargetNode, 0, len(targets))
	for i, t := range targets {
		if !t.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i))
		}
		nid, err := resolver.SynthesizeTargetNodeID(t.NodeID(), t.OriginKind(), t.Plan())
		if err != nil {
			return nil, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonIndexValueInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i), domi18n.BoundStr("value", t.NodeID()))
		}
		tb, err := plan.DeriveTargetPolicyBinding(nid.String(), t.Plan())
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		spec := ucauto.TargetNodeSpec{
			NodeID:         nid,
			PolicySubjects: tb.PolicySubjects(),
			Plan:           t.Plan(),
		}
		if t.OriginKind().IsPersistedInventory() {
			spec.Aliases = t.Aliases()
			spec.HostID = t.HostID()
			spec.HostAliases = t.HostAliases()
		}
		if t.OriginKind().IsPersistedInventory() || t.MatchedAdHocProfile().IsSome() {
			spec.Tags, spec.DefaultProfile = t.EffectiveTags(), t.NodeExecution()
			spec.Privilege, spec.PrivilegePasswordRef = t.Privilege(), t.PrivilegePasswordRef()
		}
		tn, err := ucauto.NewTargetNode(spec)
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		out = append(out, tn)
	}
	return out, nil
}

func hasTransferPrivSubField(priv uctrans.PrivilegeOptions) bool {
	return priv.TargetUser.IsSome() ||
		priv.PasswordRef.IsSome() ||
		priv.PromptMode == ports.PrivilegePromptForce ||
		(!priv.PromptMode.IsZero() && !priv.PromptMode.IsValid()) ||
		priv.SFTPServerPath.IsSome() ||
		priv.Timeout.IsSome()
}

func InheritTransferPrivilege(priv uctrans.PrivilegeOptions, target ucinv.ResolvedTarget) uctrans.PrivilegeOptions {
	if priv.UseNodeDefault {
		priv.Policy = inventory.ResolveNodeOrAutoPrivilegePolicy(priv.Policy, true, target.Privilege())
		priv.UseNodeDefault = false
	}
	if priv.IsActive() {
		priv.PasswordRef = ports.ResolveEffectivePrivilegePasswordRef(priv.PasswordRef, priv.PromptMode, target.PrivilegePasswordRef())
	}
	return priv
}

func resolveBatchTargetPrivilege(itemPriv, defaultPriv uctrans.PrivilegeOptions, target ucinv.ResolvedTarget) uctrans.PrivilegeOptions {
	priv := itemPriv
	switch {
	case priv.Policy.IsNone() && !priv.UseNodeDefault && !hasTransferPrivSubField(priv):
		priv = applyDefaultBatchPrivilege(priv, defaultPriv)
	case priv.PromptMode.IsZero() && defaultPriv.PromptMode == ports.PrivilegePromptDeny:
		priv.PromptMode = ports.PrivilegePromptDeny
	}
	return InheritTransferPrivilege(priv, target)
}

func applyDefaultBatchPrivilege(priv, defaultPriv uctrans.PrivilegeOptions) uctrans.PrivilegeOptions {
	if defaultPriv.Policy.IsSome() || defaultPriv.UseNodeDefault {
		itemMode := priv.PromptMode
		priv = defaultPriv
		if !itemMode.IsZero() {
			priv.PromptMode = itemMode
		}
		return priv
	}
	if priv.PromptMode.IsZero() && defaultPriv.PromptMode.IsValid() && defaultPriv.PromptMode != ports.PrivilegePromptForce {
		priv.PromptMode = defaultPriv.PromptMode
	}
	return priv
}

func ToBatchSCPTargets(targets []BatchSCPTarget, defaultPriv uctrans.PrivilegeOptions) ([]uctrans.BatchSCPTarget, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	out := make([]uctrans.BatchSCPTarget, 0, len(targets))
	for i, item := range targets {
		if !item.Target.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i))
		}
		nid := item.SlotNodeID
		if !nid.IsValid() {
			var err error
			nid, err = resolver.SynthesizeTargetNodeID(item.Target.NodeID(), item.Target.OriginKind(), item.Target.Plan())
			if err != nil {
				return nil, domi18n.WrapS(
					ErrInvalidRequest,
					err,
					domi18n.KeyCommonIndexValueInvalid,
					domi18n.Str("field", "targets"),
					domi18n.Int("index", i),
					domi18n.BoundStr("value", item.Target.NodeID()),
				)
			}
		}
		if _, err := plan.DeriveTargetPolicyBinding(nid.String(), item.Target.Plan()); err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		priv := resolveBatchTargetPrivilege(item.Privilege, defaultPriv, item.Target)
		out = append(out, uctrans.BatchSCPTarget{
			NodeID:    nid,
			Plan:      item.Target.Plan(),
			Privilege: priv,
		})
	}
	return out, nil
}

func NormalizeMuxSocketKey(raw string) string {
	s := strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(raw), `\\?\`), `\`, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	if len(s) >= 2 && s[1] == ':' && s[0] >= 'A' && s[0] <= 'Z' {
		s = strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

func RollbackNew(opCancel context.CancelCauseFunc, p *pool.Pool, ownsBus bool, bus *events.SystemBus, cause error) {
	if opCancel != nil {
		opCancel(cause)
	}
	if p != nil {
		_ = p.Close()
	}
	if ownsBus && bus != nil {
		bus.Close()
	}
}

func TakeMapKeys[K comparable](m map[K]struct{}) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	clear(m)
	return out
}

func CloseStreamIfNonNil(s *events.OperationStream) {
	if s != nil {
		s.Close()
	}
}

func CloseOpStreams(main *events.OperationStream, extras map[inventory.NodeID]*events.OperationStream) {
	CloseStreamIfNonNil(main)
	for _, s := range extras {
		CloseStreamIfNonNil(s)
	}
}
