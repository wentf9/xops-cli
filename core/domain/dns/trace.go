package dns

import (
	"net/netip"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// TraceStepSpec 是构造不可变解析溯源步骤 TraceStep 的显式入参。
type TraceStepSpec struct {
	Tier      ResolutionTier
	MatchKind MatchKind
	Input     string
	Resolved  string
	Server    string       // 命中的自定义 DNS 服务器或 "system"（非 DNS 步骤可空）
	Addrs     []netip.Addr // 该步解析出的 IP 列表（可选）
	Detail    string       // 结构化附加信息（如命中模式或路由后缀，非用户可见散文）
}

// TraceStep 表示统一目标解析链上的单步不可变可观测记录；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TraceStep struct {
	tier      ResolutionTier
	matchKind MatchKind
	input     string
	resolved  string
	server    string
	addrs     []netip.Addr
	detail    string
	valid     bool
}

// NewTraceStep 校验并构造不可变 TraceStep。
func NewTraceStep(spec TraceStepSpec) (TraceStep, error) {
	if !spec.Tier.IsValid() {
		return TraceStep{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tier"))
	}
	if !spec.MatchKind.IsValid() {
		return TraceStep{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "match_kind"))
	}
	addrs := make([]netip.Addr, 0, len(spec.Addrs))
	for _, a := range spec.Addrs {
		if a.IsValid() {
			addrs = append(addrs, a)
		}
	}
	return TraceStep{
		tier:      spec.Tier,
		matchKind: spec.MatchKind,
		input:     strings.TrimSpace(spec.Input),
		resolved:  strings.TrimSpace(spec.Resolved),
		server:    strings.TrimSpace(spec.Server),
		addrs:     addrs,
		detail:    strings.TrimSpace(spec.Detail),
		valid:     true,
	}, nil
}

func (s TraceStep) IsValid() bool        { return s.valid && s.tier.IsValid() && s.matchKind.IsValid() }
func (s TraceStep) IsZero() bool         { return !s.IsValid() }
func (s TraceStep) Tier() ResolutionTier { return pickIf(s.IsValid(), s.tier, TierInvalid) }
func (s TraceStep) MatchKind() MatchKind { return pickIf(s.IsValid(), s.matchKind, MatchInvalid) }
func (s TraceStep) Input() string        { return pickIf(s.IsValid(), s.input, "") }
func (s TraceStep) Resolved() string     { return pickIf(s.IsValid(), s.resolved, "") }
func (s TraceStep) Server() string       { return pickIf(s.IsValid(), s.server, "") }
func (s TraceStep) Addrs() []netip.Addr  { return pickIf(s.IsValid(), slices.Clone(s.addrs), nil) }
func (s TraceStep) Detail() string       { return pickIf(s.IsValid(), s.detail, "") }

// ResolutionTrace 表示单次目标解析全链路的不可变溯源轨迹（最多 MaxTraceSteps 步），
// 供 xops hosts resolve 与诊断通道无歧义透出“命中的层级、类别、DNS 服务器、解析 IP 与非致命探测错误”。
//
//xops:opaque
//xops:failclosed
type ResolutionTrace struct {
	steps      []TraceStep
	probeError string // 可选只读 A/AAAA 诊断探测的非致命失败摘要
	valid      bool
}

// NewResolutionTrace 构造经校验的不可变 ResolutionTrace（允许空步骤集合以表示初始化态轨迹）。
func NewResolutionTrace(steps []TraceStep, probeError string) (ResolutionTrace, error) {
	if len(steps) > MaxTraceSteps {
		return ResolutionTrace{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonCountLimit, domi18n.Str("field", "trace.steps"), domi18n.Int("count", len(steps)), domi18n.Int("limit", MaxTraceSteps))
	}
	copied := make([]TraceStep, 0, len(steps))
	for i, st := range steps {
		if !st.IsValid() {
			return ResolutionTrace{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "trace.steps"), domi18n.Int("index", i))
		}
		copied = append(copied, st)
	}
	return ResolutionTrace{
		steps:      copied,
		probeError: strings.TrimSpace(probeError),
		valid:      true,
	}, nil
}

// EmptyResolutionTrace 返回合法空轨迹，便于逐步追加记录。
func EmptyResolutionTrace() ResolutionTrace {
	return ResolutionTrace{valid: true}
}

func (t ResolutionTrace) IsValid() bool      { return t.valid }
func (t ResolutionTrace) IsZero() bool       { return !t.IsValid() }
func (t ResolutionTrace) Steps() []TraceStep { return pickIf(t.IsValid(), slices.Clone(t.steps), nil) }
func (t ResolutionTrace) ProbeError() string { return pickIf(t.IsValid(), t.probeError, "") }

// PrimaryTier 返回首个命中的权威逻辑来源层级（通常为 Managed 或 AdHocRule；若仅经 DNS 则是 CustomDNS/SystemDNS）。
func (t ResolutionTrace) PrimaryTier() ResolutionTier {
	if !t.IsValid() || len(t.steps) == 0 {
		return TierInvalid
	}
	return t.steps[0].Tier()
}

// FinalTier 返回轨迹末步对应的解析层级。
func (t ResolutionTrace) FinalTier() ResolutionTier {
	if !t.IsValid() || len(t.steps) == 0 {
		return TierInvalid
	}
	return t.steps[len(t.steps)-1].Tier()
}

// Append 追加一步合法溯源记录并返回新不可变轨迹（达到 MaxTraceSteps 上限时静默封顶避免破坏热路径）。
func (t ResolutionTrace) Append(step TraceStep) ResolutionTrace {
	if !step.IsValid() {
		return t
	}
	base := t
	if !base.IsValid() {
		base = EmptyResolutionTrace()
	}
	if len(base.steps) >= MaxTraceSteps {
		return base
	}
	next := make([]TraceStep, len(base.steps)+1)
	copy(next, base.steps)
	next[len(base.steps)] = step
	base.steps = next
	return base
}

// WithProbeError 附加只读 DNS 诊断探测的非致命错误摘要并返回新不可变轨迹。
func (t ResolutionTrace) WithProbeError(msg string) ResolutionTrace {
	base := t
	if !base.IsValid() {
		base = EmptyResolutionTrace()
	}
	base.probeError = strings.TrimSpace(msg)
	return base
}

// TraceStepView 与 ResolutionTraceView 为面向 JSON/YAML 展示边界的纯只读 DTO 投影。
type (
	//xops:dto
	TraceStepView struct {
		Tier      string   `json:"tier"`
		MatchKind string   `json:"match_kind"`
		Input     string   `json:"input,omitzero"`
		Resolved  string   `json:"resolved,omitzero"`
		Server    string   `json:"server,omitzero"`
		Addrs     []string `json:"addrs,omitzero"`
		Detail    string   `json:"detail,omitzero"`
	}
	//xops:dto
	ResolutionTraceView struct {
		PrimaryTier string          `json:"primary_tier,omitzero"`
		FinalTier   string          `json:"final_tier,omitzero"`
		Steps       []TraceStepView `json:"steps,omitzero"`
		ProbeError  string          `json:"probe_error,omitzero"`
	}
)

// ToView 将不可变 ResolutionTrace 投影为适合 CLI JSON 与日志输出的只读视图。
func (t ResolutionTrace) ToView() ResolutionTraceView {
	if !t.IsValid() {
		return ResolutionTraceView{}
	}
	steps := make([]TraceStepView, 0, len(t.steps))
	for _, st := range t.steps {
		addrs := make([]string, 0, len(st.addrs))
		for _, a := range st.addrs {
			addrs = append(addrs, a.String())
		}
		steps = append(steps, TraceStepView{
			Tier:      st.tier.String(),
			MatchKind: st.matchKind.String(),
			Input:     st.input,
			Resolved:  st.resolved,
			Server:    st.server,
			Addrs:     addrs,
			Detail:    st.detail,
		})
	}
	view := ResolutionTraceView{Steps: steps, ProbeError: t.probeError}
	if p := t.PrimaryTier(); p.IsValid() {
		view.PrimaryTier = p.String()
	}
	if f := t.FinalTier(); f.IsValid() {
		view.FinalTier = f.String()
	}
	return view
}
