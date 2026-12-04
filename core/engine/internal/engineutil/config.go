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

// Engine 事件流与诊断总线默认缓冲区大小。
const (
	DefaultSystemBusBuffer       = 64
	DefaultOperationStreamBuffer = 64
)

// EnumPair 表示枚举解析器的文本键值映射项。
type EnumPair[T any] struct {
	Key string
	Val T
}

// ParseEnumPairs 按大小写无关且裁剪空白的方式匹配枚举键列表，未命中返回绑定值的结构化错误。
func ParseEnumPairs[T any](raw string, zero T, baseErr error, pairs ...EnumPair[T]) (T, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	for _, p := range pairs {
		if p.Key == norm {
			return p.Val, nil
		}
	}
	return zero, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

// MapEnum 将底层为 uint8 的枚举按查表投影为目标类型，越界或无效时返回结构化错误。
func MapEnum[F ~uint8, T any](v F, ok bool, baseErr error, table ...T) (T, error) {
	if ok && int(v) < len(table) {
		return table[v], nil
	}
	return ZeroVal[T](), domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.Int("value", int(v)))
}

// LookupEnumName 按索引查找枚举规范名称，越界回退 fallback。
func LookupEnumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

// AppendValidEnumText 在枚举有效时向字节缓冲追加其名称，否则返回结构化错误。
func AppendValidEnumText(b []byte, valid bool, name string, baseErr error, raw uint8) ([]byte, error) {
	if !valid {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.Int("value", int(raw)))
	}
	return append(b, name...), nil
}

// UnmarshalEnumText 统一实现公开枚举类型的 TextUnmarshaler 逻辑。
func UnmarshalEnumText[T any](dst *T, zero T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

// GuardrailInput 描述编译 gate.GuardrailPolicy 所需的归一化输入参数。
type GuardrailInput struct {
	ApprovalThreshold    security.RiskLevel
	NoElicitFallback     gate.NoElicitFallback
	NodeOverrides        algebraic.Option[security.NodeOverrides]
	BlockedCommands      algebraic.Option[security.BlockedCommandMatcher]
	BlockedPatterns      []string
	ProtectedRules       []pathalg.ProtectedRule
	ProtectedPatterns    []string
	ProtectedPathRisk    algebraic.Option[security.RiskLevel]
	ApprovalTTL          algebraic.Option[algebraic.Duration]
	MaxPendingChallenges int
	MaxReplayHistory     int
}

// CompileGuardrailPolicy 解析受保护路径模式与 UTF-8 Glob 命令黑名单并编译不可变 gate.GuardrailPolicy。
func CompileGuardrailPolicy(in GuardrailInput) (gate.GuardrailPolicy, error) {
	rules := append(make([]pathalg.ProtectedRule, 0, len(in.ProtectedRules)+len(in.ProtectedPatterns)), in.ProtectedRules...)
	for _, pat := range in.ProtectedPatterns {
		r, pErr := pathalg.ParseProtectedRule(pat)
		if pErr != nil {
			return ZeroVal[gate.GuardrailPolicy](), domi18n.WrapS(ErrInvalidConfig, pErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "ProtectedPatterns"), domi18n.BoundStr("value", pat))
		}
		rules = append(rules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: in.ApprovalThreshold, NoElicitFallback: in.NoElicitFallback, NodeOverrides: in.NodeOverrides,
		BlockedCommands: in.BlockedCommands, BlockedPatterns: in.BlockedPatterns,
		ProtectedRules: rules, ProtectedPathRisk: in.ProtectedPathRisk, ApprovalTTL: in.ApprovalTTL,
		MaxPendingChallenges: in.MaxPendingChallenges, MaxReplayHistory: in.MaxReplayHistory,
	})
	return pol, WrapCfgFieldErr("GuardrailPolicy", err)
}

// ValidateBaseDeps 校验 Engine 必填基础设施端口与 SystemBus 合法性。
func ValidateBaseDeps(clk ports.Clock, ent ports.Entropy, audit ports.AuditSink, bus *events.SystemBus, busBuf int) error {
	if clk == nil || ent == nil || audit == nil {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Clock/Entropy/AuditSink"))
	}
	if (bus != nil && bus.IsClosed()) || busBuf < 0 {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SystemBus/SystemBusBuffer"))
	}
	return nil
}

// ResolveHostTrustDirs 解析 KnownHostsDB 所需的 HomeDir 与默认 known_hosts 目录（~/.ssh）。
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

// OptPosStdDuration 校验可选正时长配置并转换为标准 time.Duration。
func OptPosStdDuration(opt algebraic.Option[algebraic.Duration], name string) (time.Duration, error) {
	if d, ok := opt.Get(); ok {
		if !d.IsPositive() {
			return 0, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldPositive, domi18n.Str("field", name))
		}
		return d.Std(), nil
	}
	return 0, nil
}

// PoolConfigInput 描述构造 pool.PoolConfig 所需的全部归一化入参。
type PoolConfigInput struct {
	Dialer            ports.DialerPort
	Clock             ports.Clock
	Entropy           ports.Entropy
	Bus               *events.SystemBus
	AcquireBuffer     int
	MaxConns          int
	MaxHandles        int
	TeardownGrace     algebraic.Option[algebraic.Duration]
	IdleTTL           algebraic.Option[algebraic.Duration]
	KeepaliveInterval algebraic.Option[algebraic.Duration]
}

// BuildPoolConfig 校验可选连接池时长参数并构造 pool.PoolConfig。
func BuildPoolConfig(in PoolConfigInput) (pool.PoolConfig, error) {
	td, e1 := OptPosStdDuration(in.TeardownGrace, "PoolTeardownGrace")
	idle, e2 := OptPosStdDuration(in.IdleTTL, "PoolIdleTTL")
	ka, e3 := OptPosStdDuration(in.KeepaliveInterval, "PoolKeepaliveInterval")
	if err := errors.Join(e1, e2, e3); err != nil {
		return pool.PoolConfig{}, err
	}
	return pool.PoolConfig{
		Dialer: in.Dialer, Clock: in.Clock, Entropy: in.Entropy, Bus: in.Bus,
		AcquireBuffer: in.AcquireBuffer, MaxConns: in.MaxConns, MaxHandles: in.MaxHandles,
		TeardownGrace: td, IdleTTL: idle, DefaultKeepaliveInterval: ka,
	}, nil
}

// ResolveSystemBus 在调用方未注入 SystemBus 时按默认缓冲区容量创建自有总线。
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

// NewOperationStream 从显式熵源生成 TraceID/OperationID 并构造单次操作隔离事件流。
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

// CompileExecCommandPlan 校验互斥三选一命令来源（CommandPlan / Command / CommandArgs）并编译不可变 CommandPlan。
func CompileExecCommandPlan(planOpt algebraic.Option[execution.CommandPlan], rawCmd string, args []string, timeout algebraic.Option[algebraic.Duration]) (execution.CommandPlan, error) {
	zeroCP, sources := ZeroVal[execution.CommandPlan](), 0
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

// CompileOptionalExecCommandPlan 校验可选互斥命令来源（0 或 1 项）：全部未提供时返回 None，提供 1 项时编译不可变 CommandPlan。
func CompileOptionalExecCommandPlan(planOpt algebraic.Option[execution.CommandPlan], rawCmd string, args []string, timeout algebraic.Option[algebraic.Duration]) (algebraic.Option[execution.CommandPlan], error) {
	if planOpt.IsNone() && rawCmd == "" && len(args) == 0 {
		return algebraic.None[execution.CommandPlan](), nil
	}
	cp, err := CompileExecCommandPlan(planOpt, rawCmd, args, timeout)
	if err != nil {
		return algebraic.None[execution.CommandPlan](), err
	}
	return algebraic.Some(cp), nil
}

// ToAutoTargetNodes 将公开 ResolvedTarget 切片直接转换为 automation.TargetNode：
// 托管目标及命中 AdHocRules 的临时目标直接消费解析期快照的不可变 Tags、NodeExecution（含 Profiles 继承且不含 Global 兜底，
// 避免反向遮蔽 PlaybookSettings）、Privilege 与 PrivilegePasswordRef，并统一经 plan.DeriveTargetPolicyBinding 派生
// PolicySubjects（同时向持久化目标透传 HostID 与 HostAliases），严禁隐式二次 ListNodes 门控与幽灵审计。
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

// InheritTransferPrivilege 为远端直转/批量 SCP 继承节点级提权策略与密码引用（ADR-020 v1.2 §2.2.2）：
// 仅当调用方未显式设置 Policy 且无冲突子字段时继承节点 Policy（显式 PrivilegePolicyNone 仍可退出；
// PromptMode 为 Unset/OnDemand/Deny 不阻塞继承或非提权调用，仅 Force 与越界值计为显式子字段）；
// 当生效提权时按全仓唯一优先序（RequestRef > PromptMode==Force > NodeRef）求解提权口令引用。
func InheritTransferPrivilege(priv uctrans.PrivilegeOptions, target ucinv.ResolvedTarget) uctrans.PrivilegeOptions {
	if priv.Policy.IsNone() && !hasTransferPrivSubField(priv) {
		priv.Policy = target.Privilege()
	}
	if priv.IsActive() {
		priv.PasswordRef = ports.ResolveEffectivePrivilegePasswordRef(priv.PasswordRef, priv.PromptMode, target.PrivilegePasswordRef())
	}
	return priv
}

func resolveBatchTargetPrivilege(itemPriv, defaultPriv uctrans.PrivilegeOptions, target ucinv.ResolvedTarget) uctrans.PrivilegeOptions {
	priv := itemPriv
	switch {
	case priv.Policy.IsNone() && !hasTransferPrivSubField(priv):
		priv = applyDefaultBatchPrivilege(priv, defaultPriv)
	case priv.PromptMode.IsZero() && defaultPriv.PromptMode == ports.PrivilegePromptDeny:
		// 即使目标项显式设置了 Policy 或子字段，请求级 PrivilegePromptDeny 仍须下传，防止静默退回 OnDemand 交互弹窗。
		priv.PromptMode = ports.PrivilegePromptDeny
	}
	return InheritTransferPrivilege(priv, target)
}

func applyDefaultBatchPrivilege(priv, defaultPriv uctrans.PrivilegeOptions) uctrans.PrivilegeOptions {
	if defaultPriv.Policy.IsSome() {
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

// ToBatchSCPTargets 将公开 BatchSCPTarget 切片转换为 transfer.BatchSCPTarget（优先沿用上层已消歧的合法 SlotNodeID，
// 否则使用确定性 SynthesizeTargetNodeID；并按节点级默认继承 PrivilegePolicy 与 PrivilegePasswordRef，顶层 defaultPriv 优先于节点默认 Policy）。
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
				return nil, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonIndexValueInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i), domi18n.BoundStr("value", item.Target.NodeID()))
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

// NormalizeMuxSocketKey 规范化跨平台 ControlMaster 套接字路径键（剥离 \\?\、统一斜杠、去前导 ./ 与小写 Windows 盘符）。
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

// RollbackNew 在 Engine.New 装配失败时同步回滚已建上下文、连接池与自有诊断总线。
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

// TakeMapKeys 抽取映射全部键切片并清空原映射。
func TakeMapKeys[K comparable](m map[K]struct{}) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	clear(m)
	return out
}

// CloseStreamIfNonNil 在事件流非空时关闭以保证确定性 EOF。
func CloseStreamIfNonNil(s *events.OperationStream) {
	if s != nil {
		s.Close()
	}
}

// CloseOpStreams 闭合主事件流与全部节点子事件流。
func CloseOpStreams(main *events.OperationStream, extras map[inventory.NodeID]*events.OperationStream) {
	CloseStreamIfNonNil(main)
	for _, s := range extras {
		CloseStreamIfNonNil(s)
	}
}
