// Package automation 实现 XOps v2 自动化编排用例服务（ADR-007 / ADR-008 / ADR-009 / ADR-010 / Plan P3-T4）。
//
// 核心交付范围与安全不变量：
//   - 并行批量 exec（BatchExec）：受 core/conc.Nursery（RunWait）有界并发监督（0 裸 go），支持节点与标签排除过滤、
//     单节点独立隔离 OperationStream（确定性 EOF + panic defer 终态事件）、ScopedRootFS 沙箱输出目录（--out-dir）、
//     评估期内存借用 CommandTexts 护栏黑名单通道与确定性排序聚合报告；严格遵循 gate.WithAuthorized 包裹 pool.WithLease、
//     严分 OutcomeNotStarted 与 OutcomeUnknown（绝不重试并忠实上报 AuditOutcomeUnknown）并在 Gate Halted 熔断态立即拒绝执行；
//   - Playbook vNext 判别式 AST 执行器（RunPlaybook）：穷尽分派 shell / script / copy / template / ensure 五类封闭动作，
//     支持顶层 settings（concurrency / timeout / execution / privilege）、7 级 execution 继承链
//     （CLI > Playbook step > Playbook settings > Node > Profiles > Global > server）、StepShell/StepScript 提权与 auto 探测、
//     普通步骤确定性安全重试（OutcomeUnknown 永不重试、EnsureFSM 幂等边界、0 time.Sleep）与 CommandTexts 黑名单校验；
//     严格驱动纯函数 EnsureFSM 状态机与 FoldPlaybookReport 确定性折叠；两步审批绑定 100% 由显式入参确定、零门控前抽熵漂移；
//     copy / template / script 严守双模态本地 FS 隔离（MCP 路径缺席 OperatorReadFS 即 Fail-Closed，沙箱源与输出经 ScopedRootFS），
//     远端路径全程 0 path/filepath 并在非 DirectOperator 配置档下执行 Round-2 软链规范化与受保护路径复核。
package automation

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultConcurrency           = 8
	maxConcurrency               = 64
	defaultMaxScriptBytes  int64 = 4 << 20
	maxAllowedScriptBytes  int64 = 16 << 20
	defaultMaxTemplateSize int64 = 4 << 20
	maxAllowedTemplateSize int64 = 16 << 20
	defaultMaxCopyBytes    int64 = 64 << 20
	maxAllowedCopyBytes    int64 = 64 << 20
	defaultOutDirPerm            = 0o700
	defaultOutFilePerm           = 0o600
)

// 本包导出的不可变哨兵错误（只读重导出自内部叶包 autoplan），供 core/engine、CLI/MCP 与测试经 errors.Is 精确区分故障类别。
var (
	ErrNilContext              = autoplan.ErrNilContext
	ErrInvalidConfig           = autoplan.ErrInvalidConfig
	ErrServiceNotInitialized   = autoplan.ErrServiceNotInitialized
	ErrInvalidRequest          = autoplan.ErrInvalidRequest
	ErrNoTargets               = autoplan.ErrNoTargets
	ErrOperatorReadUnavailable = autoplan.ErrOperatorReadUnavailable
	ErrScopedFSUnavailable     = autoplan.ErrScopedFSUnavailable
	ErrInventoryUnavailable    = autoplan.ErrInventoryUnavailable
	ErrTemplateRender          = autoplan.ErrTemplateRender
	ErrBatchFailed             = autoplan.ErrBatchFailed
	ErrPlaybookFailed          = autoplan.ErrPlaybookFailed
	ErrPlaybookAborted         = autoplan.ErrPlaybookAborted
	ErrUncertainOutcome        = autoplan.ErrUncertainOutcome
	ErrUncertainDurability     = autoplan.ErrUncertainDurability
	ErrUnsupportedAction       = autoplan.ErrUnsupportedAction
	ErrSymlinkPolicyDenied     = autoplan.ErrSymlinkPolicyDenied
)

// ServiceConfig 定义自动化用例服务 Service 的显式出站依赖配置；
// MCP 路径物理不注入 OperatorReadFS，使需读取操作员任意路径的 Playbook 步骤自动 Fail-Closed。
type ServiceConfig struct {
	Gate                 gate.Authorizer                           // 必填：能力门控授权器（ADR-008）
	Pool                 *pool.Pool                                // 必填：双通道纯内存 Actor 连接池（ADR-009）
	Clock                ports.Clock                               // 必填：确定性时钟与可取消定时器端口（0 time.Sleep）
	Entropy              ports.Entropy                             // 必填：显式熵源端口
	Env                  ports.EnvPort                             // 可选：SendEnv 环境变量过滤端口
	ScopedFS             ports.ScopedRootFS                        // 可选：沙箱本地文件系统端口（--out-dir 与沙箱源文件）
	OperatorReadFS       ports.OperatorReadFS                      // 可选：操作员只读本地源端口（MCP 路径留 nil）
	Inventory            *ucinv.Service                            // 可选：资产与目标解析服务（按 TargetSelector 动态解析节点）
	ShellProbe           ports.ShellProbePort                      // 可选：2 阶段远端 Shell 方言探测端口（提权前重投影未知外层方言）
	Escalator            ports.PrivilegeEscalationPort             // 可选：远端提权执行端口（Playbook StepShell/StepScript 提权）
	Vault                ports.SecretVault                         // 可选：全作用域凭据库端口（借用提权口令，0 明文消费）
	Interaction          ports.InteractionPort                     // 可选：人工交互端口（交互式提权口令提示，MCP 留 nil）
	SystemBus            *events.SystemBus                         // 可选：非阻塞诊断总线
	DiagnosticSink       ports.DiagnosticSink                      // 可选：ADR-019 C3 无锁脱敏诊断输出端口（Playbook/MCP ForwardAgent 裁剪告警）
	DisallowForwardAgent bool                                      // 可选：物理禁止 Agent 转发（MCP 视图置 true；Playbook 路径恒执行裁剪与显式拒绝）
	DefaultExecution     algebraic.Option[execution.LaunchProfile] // 可选：全局默认远端启动配置（7 级继承链 Global 层）
	DefaultConcurrency   int                                       // 可选：默认并发度（0 默认 8，上限 64）
	MaxScriptBytes       int64                                     // 可选：脚本文件字节上限（0 默认 4 MiB，上限 16 MiB）
	MaxTemplateBytes     int64                                     // 可选：模板文件字节上限（0 默认 4 MiB，上限 16 MiB）
	MaxCopyBytes         int64                                     // 可选：copy 文件字节上限（0 默认 64 MiB，上限 64 MiB）
}

// NodeStreamFactory 按需为动态解析的单个节点构造独立隔离的 OperationStream；
// 回调在门控授权之后、派发节点工作协程之前同步执行，流由 automation.Service 在节点结束或 panic 时确定性闭合。
type NodeStreamFactory func(nodeID inventory.NodeID, traceID security.TraceID, opID security.OperationID) (*events.OperationStream, error)

// TargetNodeSpec 是构造不可变目标节点快照 TargetNode 的显式入参规格。
type TargetNodeSpec struct {
	NodeID               inventory.NodeID
	PolicySubjects       []string
	Aliases              []inventory.Alias
	HostID               algebraic.Option[inventory.HostID]
	HostAliases          []inventory.Alias
	Plan                 plan.SealedConnectionPlan
	Tags                 []inventory.Tag
	DefaultProfile       algebraic.Option[execution.LaunchProfile]
	Privilege            algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
}

// TargetNode 表示经校验的不可变目标节点执行快照（含 Merkle 连接计划、策略求值主体、托管主机标识与别名、标签、节点默认启动配置与提权策略）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TargetNode struct {
	nodeID               inventory.NodeID
	policySubjects       []string
	aliases              []inventory.Alias
	hostID               algebraic.Option[inventory.HostID]
	hostAliases          []inventory.Alias
	plan                 plan.SealedConnectionPlan
	tags                 []inventory.Tag
	defaultProfile       algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	valid                bool
}

// NewTargetNode 校验节点标识、Merkle 连接计划、可选托管主机标识、标签、可选启动配置与提权策略并构造不可变 TargetNode；
// 强制经 plan.DeriveTargetPolicyBinding 补算完整授权策略主体并与显式传入 PolicySubjects 求并，消除直调遗漏风险。
func NewTargetNode(spec TargetNodeSpec) (TargetNode, error) {
	if !spec.NodeID.IsValid() || !spec.Plan.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.NodeID/Plan"))
	}
	if hid, ok := spec.HostID.Get(); ok && !hid.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.HostID"))
	}
	if prof, ok := spec.DefaultProfile.Get(); ok && !prof.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.DefaultProfile"))
	}
	if priv, ok := spec.Privilege.Get(); ok && !priv.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.Privilege"))
	}
	if ref, ok := spec.PrivilegePasswordRef.Get(); ok && !ref.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.PrivilegePasswordRef"))
	}
	tags, err := autoplan.CanonicalizeTags(spec.Tags)
	if err != nil {
		return TargetNode{}, err
	}
	tb, err := plan.DeriveTargetPolicyBinding(spec.NodeID.String(), spec.Plan)
	if err != nil {
		return TargetNode{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	aliases := canonicalizeValidTargetAliases(spec.Aliases)
	hostAliases := canonicalizeValidTargetAliases(spec.HostAliases)
	mergedSubjects := make([]string, 0, len(tb.PolicySubjects())+len(spec.PolicySubjects))
	mergedSubjects = append(mergedSubjects, tb.PolicySubjects()...)
	mergedSubjects = append(mergedSubjects, spec.PolicySubjects...)
	subjects := autoplan.CanonicalizePolicySubjects(spec.NodeID, mergedSubjects)
	return TargetNode{
		nodeID:               spec.NodeID,
		policySubjects:       subjects,
		aliases:              aliases,
		hostID:               spec.HostID,
		hostAliases:          hostAliases,
		plan:                 spec.Plan,
		tags:                 tags,
		defaultProfile:       spec.DefaultProfile,
		privilege:            spec.Privilege,
		privilegePasswordRef: spec.PrivilegePasswordRef,
		valid:                true,
	}, nil
}

func canonicalizeValidTargetAliases(in []inventory.Alias) []inventory.Alias {
	if len(in) == 0 {
		return nil
	}
	out := make([]inventory.Alias, 0, len(in))
	for _, a := range in {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IsValid / IsZero / 只读访问器（零值恒无效并失败关闭）。
func (t TargetNode) IsValid() bool            { return t.valid && t.nodeID.IsValid() && t.plan.IsValid() }
func (t TargetNode) IsZero() bool             { return !t.IsValid() }
func (t TargetNode) NodeID() inventory.NodeID { return t.nodeID }
func (t TargetNode) PolicySubjects() []string { return slices.Clone(t.policySubjects) }
func (t TargetNode) HostID() algebraic.Option[inventory.HostID] {
	return autoplan.PickIf(t.IsValid(), t.hostID, algebraic.None[inventory.HostID]())
}
func (t TargetNode) HostAliases() []inventory.Alias {
	return autoplan.PickIf(t.IsValid(), slices.Clone(t.hostAliases), nil)
}
func (t TargetNode) Plan() plan.SealedConnectionPlan { return t.plan }
func (t TargetNode) Tags() []inventory.Tag           { return slices.Clone(t.tags) }
func (t TargetNode) DefaultProfile() algebraic.Option[execution.LaunchProfile] {
	return autoplan.PickIf(t.IsValid(), t.defaultProfile, algebraic.None[execution.LaunchProfile]())
}
func (t TargetNode) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return autoplan.PickIf(t.IsValid(), t.privilege, algebraic.None[inventory.PrivilegePolicy]())
}
func (t TargetNode) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return autoplan.PickIf(t.IsValid(), t.privilegePasswordRef, algebraic.None[secret.Ref]())
}

// BatchExecRequest 描述并发批量 exec 用例的强类型输入（P3-T4）。
// Targets 与 Selector 可组合使用：两者并存时先按 Selector 筛选 Targets；仅提供 Selector 时经 Inventory 解析。
type BatchExecRequest struct {
	Targets                 []TargetNode
	Selector                algebraic.Option[playbook.TargetSelector]
	Selection               algebraic.Option[resolver.SelectionRequest] // 可选：统一多目标选择器与零 DNS 排除请求（优先于 Selector）
	CLIOptions              option.OptionLayer
	AllowDNSResolve         bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false；MCP/DisallowForwardAgent 下强制 false）
	AllowAdHocRules         bool // 可选：正向失败关闭开关，允许末跳 OriginAdHoc 命中顶层只读 adhoc_rules（零值 false；MCP/DisallowForwardAgent 下强制 false，ADR-021 R-B4）
	ExcludeNodes            []inventory.NodeID
	ExcludeTags             []inventory.Tag
	Command                 execution.CommandPlan
	ExecutionOverride       algebraic.Option[execution.LaunchProfile]
	Privilege               algebraic.Option[inventory.PrivilegePolicy] // 可选：CLI 级提权覆写（高优先级于节点级 Privilege）
	PrivilegeTargetUser     algebraic.Option[option.Username]           // 可选：提权目标用户（默认 root）
	PrivilegePasswordRef    algebraic.Option[secret.Ref]                // 可选：共享提权口令引用（各工作协程独立借用，支持完整并发）
	PromptPrivilegePassword bool                                        // 可选：交互式提权口令（无 PasswordRef 时在 PromptSecret 闭包内 0 n.Go 顺序循环）
	Concurrency             int
	MaxOutputBytes          uint64
	OutputDir               algebraic.Option[pathalg.LocalDir]
	FailFast                bool
	Risk                    algebraic.Option[security.RiskLevel]
	Approval                algebraic.Option[gate.ApprovalSubmission]
	OperationStream         *events.OperationStream
	NodeStreams             map[inventory.NodeID]*events.OperationStream
	NodeStreamFactory       NodeStreamFactory
}

// BatchNodeResult 表示批量 exec 单个节点的不可变执行结果快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type BatchNodeResult struct {
	nodeID     inventory.NodeID
	outcome    execution.ExecutionOutcome
	stdout     []byte
	stderr     []byte
	truncated  bool
	duration   algebraic.Duration
	stdoutFile algebraic.Option[pathalg.LocalRootedDest]
	stderrFile algebraic.Option[pathalg.LocalRootedDest]
	errMsg     string
	err        error
	valid      bool
}

// BatchNodeResult 只读访问器与语义判定（严分 OutcomeNotStarted / OutcomeCompleted / OutcomeUnknown）。
func (r BatchNodeResult) IsValid() bool {
	return r.valid && r.nodeID.IsValid() && r.outcome != nil && r.outcome.IsValid() && !r.duration.IsNegative()
}
func (r BatchNodeResult) IsZero() bool                        { return !r.IsValid() }
func (r BatchNodeResult) NodeID() inventory.NodeID            { return r.nodeID }
func (r BatchNodeResult) Outcome() execution.ExecutionOutcome { return r.outcome }
func (r BatchNodeResult) Stdout() []byte                      { return bytes.Clone(r.stdout) }
func (r BatchNodeResult) Stderr() []byte                      { return bytes.Clone(r.stderr) }
func (r BatchNodeResult) Truncated() bool                     { return r.IsValid() && r.truncated }
func (r BatchNodeResult) Duration() algebraic.Duration        { return r.duration }
func (r BatchNodeResult) StdoutFile() algebraic.Option[pathalg.LocalRootedDest] {
	return r.stdoutFile
}
func (r BatchNodeResult) StderrFile() algebraic.Option[pathalg.LocalRootedDest] {
	return r.stderrFile
}
func (r BatchNodeResult) Err() error           { return r.err }
func (r BatchNodeResult) ErrorMessage() string { return r.errMsg }
func (r BatchNodeResult) IsOutcomeUnknown() bool {
	return r.IsValid() && r.outcome.Kind() == execution.OutcomeKindUnknown
}
func (r BatchNodeResult) IsNotStarted() bool {
	return r.IsValid() && r.outcome.Kind() == execution.OutcomeKindNotStarted
}
func (r BatchNodeResult) Succeeded() bool {
	if !r.IsValid() || r.err != nil {
		return false
	}
	c, ok := r.outcome.(*execution.OutcomeCompleted)
	return ok && c.Succeeded()
}

type batchNodeResultWire struct {
	NodeID       inventory.NodeID                          `json:"node_id"`
	OutcomeKind  execution.OutcomeKind                     `json:"outcome_kind"`
	Succeeded    bool                                      `json:"succeeded"`
	Truncated    bool                                      `json:"truncated,omitzero"`
	Duration     algebraic.Duration                        `json:"duration"`
	StdoutBytes  int                                       `json:"stdout_bytes"`
	StderrBytes  int                                       `json:"stderr_bytes"`
	StdoutFile   algebraic.Option[pathalg.LocalRootedDest] `json:"stdout_file,omitzero"`
	StderrFile   algebraic.Option[pathalg.LocalRootedDest] `json:"stderr_file,omitzero"`
	ErrorMessage string                                    `json:"error_message,omitzero"`
}

// MarshalJSONTo 实现 BatchNodeResult 的 Go 1.27 encoding/json/v2 确定性编码（零裸 time.Duration）；零值失败关闭。
func (r BatchNodeResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, batchNodeResultWire{
		NodeID: r.nodeID, OutcomeKind: r.outcome.Kind(), Succeeded: r.Succeeded(),
		Truncated: r.truncated, Duration: r.duration, StdoutBytes: len(r.stdout), StderrBytes: len(r.stderr),
		StdoutFile: r.stdoutFile, StderrFile: r.stderrFile, ErrorMessage: r.errMsg,
	})
}

// BatchExecReport 表示跨节点批量 exec 按 NodeID 确定性排序折叠的不可变汇总报告；零值恒无效。
//
//xops:opaque
//xops:failclosed
type BatchExecReport struct {
	results                                                    []BatchNodeResult
	succeededCount, failedCount, unknownCount, notStartedCount int
	hasUnknownOutcome, valid                                   bool
	duration                                                   algebraic.Duration
}

// BatchExecReport 只读访问器与确定性 JSON 编码。
func (r BatchExecReport) IsValid() bool {
	return r.valid && len(r.results) > 0 && !r.duration.IsNegative()
}
func (r BatchExecReport) IsZero() bool { return !r.IsValid() }
func (r BatchExecReport) Results() []BatchNodeResult {
	if !r.IsValid() {
		return nil
	}
	out := make([]BatchNodeResult, len(r.results))
	for i, item := range r.results {
		item.stdout, item.stderr = bytes.Clone(item.stdout), bytes.Clone(item.stderr)
		out[i] = item
	}
	return out
}
func (r BatchExecReport) SucceededCount() int          { return r.succeededCount }
func (r BatchExecReport) FailedCount() int             { return r.failedCount }
func (r BatchExecReport) UnknownCount() int            { return r.unknownCount }
func (r BatchExecReport) NotStartedCount() int         { return r.notStartedCount }
func (r BatchExecReport) HasUnknownOutcome() bool      { return r.IsValid() && r.hasUnknownOutcome }
func (r BatchExecReport) Duration() algebraic.Duration { return r.duration }

type batchExecReportWire struct {
	Results           []BatchNodeResult  `json:"results"`
	SucceededCount    int                `json:"succeeded_count"`
	FailedCount       int                `json:"failed_count"`
	UnknownCount      int                `json:"unknown_count"`
	NotStartedCount   int                `json:"not_started_count"`
	HasUnknownOutcome bool               `json:"has_unknown_outcome"`
	Duration          algebraic.Duration `json:"duration"`
}

// MarshalJSONTo 实现 BatchExecReport 的 Go 1.27 encoding/json/v2 确定性编码；零值失败关闭。
func (r BatchExecReport) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, batchExecReportWire{
		Results: r.results, SucceededCount: r.succeededCount, FailedCount: r.failedCount,
		UnknownCount: r.unknownCount, NotStartedCount: r.notStartedCount,
		HasUnknownOutcome: r.hasUnknownOutcome, Duration: r.duration,
	})
}

// CanonicalJSON 使用 Go 1.27 encoding/json/v2 Deterministic(true) 序列化规范报告。
func (r BatchExecReport) CanonicalJSON() ([]byte, error) {
	if !r.IsValid() {
		return nil, ErrInvalidRequest
	}
	return jsonv2.Marshal(r, jsonv2.Deterministic(true))
}

// PlaybookRequest 描述 Playbook vNext 判别式 AST 执行用例的强类型输入（P3-T4 / M1-T4）。
// 请求级 DefaultProfile、Concurrency、Timeout 与 Privilege 作为 CLI 覆写层，严格高于 Playbook settings / step / Node / Global。
type PlaybookRequest struct {
	Playbook                playbook.Playbook
	Targets                 []TargetNode
	Selection               algebraic.Option[resolver.SelectionRequest] // 可选：CLI/MCP 显式目标与排除覆写请求（强制叠加 Playbook 内置排除）
	CLIOptions              option.OptionLayer
	AllowDNSResolve         bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false；MCP/DisallowForwardAgent 下强制 false）
	AllowAdHocRules         bool // 可选：正向失败关闭开关，允许末跳 OriginAdHoc 命中顶层只读 adhoc_rules（零值 false；MCP/DisallowForwardAgent 下强制 false，ADR-021 R-B4）
	DefaultProfile          algebraic.Option[execution.LaunchProfile]
	Privilege               algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef    algebraic.Option[secret.Ref]
	PrivilegeTargetUser     algebraic.Option[option.Username]
	PromptPrivilegePassword bool
	ScopedSourceRoot        algebraic.Option[pathalg.LocalDir]
	Concurrency             int
	Timeout                 algebraic.Option[algebraic.Duration]
	ExtraVars               map[string]string
	Risk                    algebraic.Option[security.RiskLevel]
	Approval                algebraic.Option[gate.ApprovalSubmission]
	OperationStream         *events.OperationStream
	NodeStreams             map[inventory.NodeID]*events.OperationStream
	NodeStreamFactory       NodeStreamFactory
}

// PlaybookRunResult 封装 Playbook 执行的不可变折叠报表与元状态；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PlaybookRunResult struct {
	report            playbook.PlaybookReport
	aborted           bool
	hasUnknownOutcome bool
	duration          algebraic.Duration
	valid             bool
}

// PlaybookRunResult 只读访问器（零值恒无效并失败关闭）。
func (r PlaybookRunResult) IsValid() bool {
	return r.valid && r.report.IsValid() && !r.duration.IsNegative()
}
func (r PlaybookRunResult) IsZero() bool                    { return !r.IsValid() }
func (r PlaybookRunResult) Report() playbook.PlaybookReport { return r.report }
func (r PlaybookRunResult) Aborted() bool                   { return r.IsValid() && r.aborted }
func (r PlaybookRunResult) HasUnknownOutcome() bool         { return r.IsValid() && r.hasUnknownOutcome }
func (r PlaybookRunResult) Duration() algebraic.Duration    { return r.duration }

type playbookRunResultWire struct {
	Report            playbook.PlaybookReport `json:"report"`
	Aborted           bool                    `json:"aborted"`
	HasUnknownOutcome bool                    `json:"has_unknown_outcome"`
	Duration          algebraic.Duration      `json:"duration"`
}

// MarshalJSONTo 实现 PlaybookRunResult 的 Go 1.27 encoding/json/v2 确定性编码；零值失败关闭。
func (r PlaybookRunResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, playbookRunResultWire{
		Report:            r.report,
		Aborted:           r.aborted,
		HasUnknownOutcome: r.hasUnknownOutcome,
		Duration:          r.duration,
	})
}
