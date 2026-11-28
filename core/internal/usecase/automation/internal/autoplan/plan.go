package autoplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"text/template"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// TargetMeta 是供纯规划/摘要/路径收集函数使用的轻量只读节点投影，与父包 TargetNode 解耦。
type TargetMeta struct {
	NodeID inventory.NodeID
	Plan   plan.SealedConnectionPlan
	Tags   []inventory.Tag
}

// PlaybookPathInventory 记录 Playbook 在目标节点集上的词法远端路径并集与按节点映射的待探测路径。
type PlaybookPathInventory struct {
	LexicalPaths []string
	NodePaths    map[inventory.NodeID][]pathalg.RemotePath
	HasProbePath bool
	HasFileWrite bool
}

// MergeStringMaps 合并基础变量表与覆盖变量表，返回新映射（双空返回 nil）。
func MergeStringMaps(base, extra map[string]string) map[string]string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(extra))
	maps.Copy(out, base)
	maps.Copy(out, extra)
	return out
}

// CanonicalizeTags 校验、克隆、排序并去重节点标签切片。
func CanonicalizeTags(raw []inventory.Tag) ([]inventory.Tag, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	for i, tag := range raw {
		if !tag.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "tags"), domi18n.Int("index", i))
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, inventory.Tag.Compare)
	return slices.CompactFunc(out, inventory.Tag.Equal), nil
}

// CanonicalizeNodeIDs 校验、克隆、排序并去重排除节点标识切片。
func CanonicalizeNodeIDs(raw []inventory.NodeID) ([]inventory.NodeID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	for i, id := range raw {
		if !id.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "exclude_nodes"), domi18n.Int("index", i))
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, inventory.NodeID.Compare)
	return slices.CompactFunc(out, inventory.NodeID.Equal), nil
}

// IsNodeExcluded 判断指定节点标识或标签是否命中已排序的排除列表。
func IsNodeExcluded(id inventory.NodeID, tags []inventory.Tag, exNodes []inventory.NodeID, exTags []inventory.Tag) bool {
	if _, found := slices.BinarySearchFunc(exNodes, id, inventory.NodeID.Compare); found {
		return true
	}
	for _, tag := range tags {
		if _, found := slices.BinarySearchFunc(exTags, tag, inventory.Tag.Compare); found {
			return true
		}
	}
	return false
}

// DigestTargetPlans 对已按 NodeID 排序的目标集合计算确定性 Merkle 摘要，
// 使两步审批信封锚定精确的目标主机列表与每跳连接计划（零门控前抽熵漂移）。
func DigestTargetPlans(targets []TargetMeta) security.Digest {
	h := sha256.New()
	writeLenPrefixed(h, BatchPlansDigestDomainTag)
	writeUint64BE(h, uint64(len(targets)))
	for _, t := range targets {
		writeLenPrefixed(h, t.NodeID.String())
		writeLenPrefixed(h, t.Plan.PlanDigest().String())
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum)
}

// DigestStringMap 按字典序对字符串映射计算带域分隔符的确定性 SHA-256 摘要。
func DigestStringMap(domainTag string, m map[string]string) security.Digest {
	h := sha256.New()
	writeLenPrefixed(h, domainTag)
	keys := slices.Sorted(maps.Keys(m))
	writeUint64BE(h, uint64(len(keys)))
	for _, k := range keys {
		writeLenPrefixed(h, k)
		writeLenPrefixed(h, m[k])
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum)
}

func writeLenPrefixed(w io.Writer, s string) {
	writeUint64BE(w, uint64(len(s)))
	_, _ = io.WriteString(w, s)
}

func writeUint64BE(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

// ExtractNodeIDStrings 提取目标切片的有序节点 ID 字符串列表。
func ExtractNodeIDStrings(targets []TargetMeta) []string {
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = t.NodeID.String()
	}
	return out
}

// SingleTargetMeta 在仅存在单一目标节点时返回其节点 ID 与末跳端点供门控绑定填充。
func SingleTargetMeta(targets []TargetMeta, nodeIDs []string) (string, algebraic.Option[netaddr.Endpoint]) {
	if len(targets) != 1 {
		return "", algebraic.None[netaddr.Endpoint]()
	}
	if hop, ok := targets[0].Plan.Target(); ok {
		return nodeIDs[0], algebraic.Some(hop.Endpoint())
	}
	return nodeIDs[0], algebraic.None[netaddr.Endpoint]()
}

// FormatLaunchProfile 格式化远端启动配置为确定性短串（dialect/interpreter/login_mode）。
func FormatLaunchProfile(p execution.LaunchProfile) string {
	d := "unset"
	if v, ok := p.DialectOption().Get(); ok {
		d = v.String()
	}
	return d + "/" + p.Interpreter().String() + "/" + p.LoginMode().String()
}

// ResolveEffectiveProfile 按步骤配置 > 节点默认配置 > Playbook 默认配置的优先级求解启动配置。
func ResolveEffectiveProfile(stepProf, nodeProf algebraic.Option[execution.LaunchProfile], defaultProf execution.LaunchProfile) execution.LaunchProfile {
	if p, ok := stepProf.Get(); ok && p.IsValid() {
		return p
	}
	if p, ok := nodeProf.Get(); ok && p.IsValid() {
		return p
	}
	return defaultProf
}

// ResolveScriptProfile 求解脚本步骤的有效启动配置：若仍为 server 解释器则回退 POSIX sh。
func ResolveScriptProfile(stepProf, nodeProf algebraic.Option[execution.LaunchProfile], defaultProf execution.LaunchProfile) execution.LaunchProfile {
	prof := ResolveEffectiveProfile(stepProf, nodeProf, defaultProf)
	if prof.Interpreter() == execution.InterpreterServer {
		if posixSH, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit); err == nil {
			return posixSH
		}
	}
	return prof
}

// EffectiveBatchCommand 在基础命令使用默认 server 启动配置且节点定义了有效默认配置时派生节点级命令计划。
func EffectiveBatchCommand(base execution.CommandPlan, nodeProf algebraic.Option[execution.LaunchProfile]) (execution.CommandPlan, error) {
	if !base.Profile().Equal(execution.DefaultServerLaunchProfile()) {
		return base, nil
	}
	prof, ok := nodeProf.Get()
	if !ok || !prof.IsValid() || prof.Equal(base.Profile()) {
		return base, nil
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: base.Kind(), Profile: prof, Command: base.Command(), Argv: base.Argv(),
		WorkDir: base.WorkDir(), Env: base.Env(), Timeout: base.Timeout(),
		MaxOutputBytes: algebraic.Some(base.MaxOutputBytes()), PTY: base.PTY(),
	})
}

// FilterSendEnv 按末跳传输策略的 SendEnv 通配规则过滤本机环境变量。
func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	if filter := targetHop.Transport().SendEnv(); !filter.IsUnset() && env != nil {
		return filter.Filter(env.Environ())
	}
	return nil
}

// CollectPlaybookRemotePaths 收集 Playbook 各步骤匹配目标节点的远端写目标与工作目录集合。
func CollectPlaybookRemotePaths(pb playbook.Playbook, targets []TargetMeta) (PlaybookPathInventory, error) {
	lexSet := make(map[string]struct{})
	nodeSets := make(map[inventory.NodeID]map[string]pathalg.RemotePath, len(targets))
	hasWrite := false
	for _, st := range pb.StepSlice() {
		stepPaths, stepWrites, err := ExtractActionRemotePaths(st.Action())
		if err != nil {
			return PlaybookPathInventory{}, err
		}
		hasWrite = hasWrite || stepWrites
		recordStepNodePaths(st, stepPaths, targets, lexSet, nodeSets)
	}
	nodePaths, hasProbe := sortNodeRemotePaths(nodeSets)
	return PlaybookPathInventory{
		LexicalPaths: slices.Sorted(maps.Keys(lexSet)), NodePaths: nodePaths,
		HasProbePath: hasProbe, HasFileWrite: hasWrite,
	}, nil
}

func recordStepNodePaths(st playbook.Step, stepPaths []pathalg.RemotePath, targets []TargetMeta, lexSet map[string]struct{}, nodeSets map[inventory.NodeID]map[string]pathalg.RemotePath) {
	if len(stepPaths) == 0 {
		return
	}
	for _, target := range targets {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		m := nodeSets[target.NodeID]
		if m == nil {
			m = make(map[string]pathalg.RemotePath, len(stepPaths))
			nodeSets[target.NodeID] = m
		}
		for _, p := range stepPaths {
			lexSet[p.String()], m[p.String()] = struct{}{}, p
		}
	}
}

func sortNodeRemotePaths(nodeSets map[inventory.NodeID]map[string]pathalg.RemotePath) (map[inventory.NodeID][]pathalg.RemotePath, bool) {
	nodePaths := make(map[inventory.NodeID][]pathalg.RemotePath, len(nodeSets))
	hasProbe := false
	for id, m := range nodeSets {
		keys := slices.Sorted(maps.Keys(m))
		list := make([]pathalg.RemotePath, 0, len(keys))
		for _, k := range keys {
			list = append(list, m[k])
		}
		hasProbe = hasProbe || len(list) > 0
		nodePaths[id] = list
	}
	return nodePaths, hasProbe
}

// ExtractActionRemotePaths 穷尽提取封闭 StepAction 涉及的全部远端路径及是否包含文件写操作。
func ExtractActionRemotePaths(act playbook.StepAction) ([]pathalg.RemotePath, bool, error) {
	switch v := act.(type) {
	case *playbook.StepShell:
		if wd, ok := v.WorkDir().Get(); ok && wd.IsValid() {
			return []pathalg.RemotePath{wd}, false, nil
		}
		return nil, false, nil
	case *playbook.StepScript:
		if wd, ok := v.WorkDir().Get(); ok && wd.IsValid() {
			return []pathalg.RemotePath{wd}, false, nil
		}
		return nil, false, nil
	case *playbook.StepCopy:
		return []pathalg.RemotePath{v.Dest()}, true, nil
	case *playbook.StepTemplate:
		return []pathalg.RemotePath{v.Dest()}, true, nil
	case *playbook.StepEnsure:
		p1, w1, e1 := ExtractActionRemotePaths(v.Check())
		p2, w2, e2 := ExtractActionRemotePaths(v.Action())
		return append(p1, p2...), w1 || w2, FirstErr(e1, e2)
	default:
		return nil, false, ErrUnsupportedAction
	}
}

// StepMatchesAnyTarget 判断步骤标签过滤是否至少命中目标集合中的一个节点。
func StepMatchesAnyTarget(st playbook.Step, targets []TargetMeta) bool {
	return slices.ContainsFunc(targets, func(t TargetMeta) bool { return st.MatchesTags(t.Tags) })
}

// SourceCacheKey 生成以软链策略与源路径拼接的只读快照缓存键。
func SourceCacheKey(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy) string {
	return policy.String() + "\x00" + src.String()
}

type limitedBufferWriter struct {
	buf   *bytes.Buffer
	limit int64
}

func (w *limitedBufferWriter) Write(p []byte) (int, error) {
	if int64(w.buf.Len())+int64(len(p)) > w.limit {
		return 0, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoTemplateSizeLimit, domi18n.Int64("size", int64(w.buf.Len())+int64(len(p))), domi18n.Int64("limit", w.limit))
	}
	return w.buf.Write(p)
}

// RenderPlaybookTemplate 以 missingkey=error 与有界输出上限安全渲染 StepTemplate 文本模板。
func RenderPlaybookTemplate(tmplText string, vars map[string]string, maxBytes int64) ([]byte, error) {
	t, err := template.New("playbook").Option("missingkey=error").Parse(tmplText)
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrTemplateRender, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&limitedBufferWriter{buf: &buf, limit: maxBytes}, vars); err != nil {
		if errors.Is(err, ports.ErrLimitExceeded) {
			return nil, err
		}
		return nil, domi18n.WrapSentinel(ErrTemplateRender, err)
	}
	return buf.Bytes(), nil
}

// ResolveStepFilePerm 校验并解析 copy/template 步骤的可选远端文件权限位（未指定默认 0644）。
func ResolveStepFilePerm(modeOpt algebraic.Option[playbook.FileMode]) (fs.FileMode, error) {
	m, ok := modeOpt.Get()
	if !ok {
		return DefaultRemoteFilePerm, nil
	}
	if !m.IsValid() {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "file_mode"))
	}
	p := fs.FileMode(m.Bits())
	if p == 0 || p != p.Perm() {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", "0"+strconv.FormatUint(uint64(m.Bits()), 8)))
	}
	return p, nil
}

// FindFirstUnknownPlaybookOutcome 查找步骤记录序列中首个 OutcomeKindUnknown 的结果。
func FindFirstUnknownPlaybookOutcome(records []playbook.StepExecutionRecord) execution.ExecutionOutcome {
	for _, rec := range records {
		if out, ok := rec.Outcome().Get(); ok && out != nil && out.Kind() == execution.OutcomeKindUnknown {
			return out
		}
	}
	return nil
}

// ClassifyPlaybookRunError 按 OutcomeUnknown > GateHalted > runErr > 折叠报表状态的严格偏序归类 Playbook 终态错误。
func ClassifyPlaybookRunError(status playbook.NodeStatus, aborted bool, firstUnknown execution.ExecutionOutcome, runErr error, halted bool) error {
	if firstUnknown != nil {
		cause := ErrUncertainOutcome
		if halted {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, gate.ErrGateHalted)
		} else if runErr != nil && !errors.Is(runErr, ErrUncertainOutcome) {
			cause = domi18n.WrapSentinel(ErrUncertainOutcome, runErr)
		}
		if wrapped, err := gate.WrapOutcomeError(firstUnknown, cause); err == nil {
			return wrapped
		}
		return cause
	}
	if halted && !errors.Is(runErr, gate.ErrGateHalted) {
		return PickIf[error](runErr != nil, domi18n.WrapSentinel(gate.ErrGateHalted, runErr), gate.ErrGateHalted)
	}
	if runErr != nil {
		return runErr
	}
	switch status {
	case playbook.NodeStatusSucceeded, playbook.NodeStatusChanged:
		return nil
	case playbook.NodeStatusAborted:
		return ErrPlaybookAborted
	case playbook.NodeStatusOutcomeUnknown:
		return ErrUncertainOutcome
	default:
		return PickIf[error](aborted, domi18n.WrapSentinel(ErrPlaybookAborted, ErrPlaybookFailed), ErrPlaybookFailed)
	}
}

// PlaybookCompletedFields 计算 Playbook 聚合终态事件所需的 (outcome, succeeded, code, msg) 四元组。
func PlaybookCompletedFields(valid bool, status playbook.NodeStatus, firstUnknown execution.ExecutionOutcome, gateErr error, panicked bool) (execution.ExecutionOutcome, bool, string, string) {
	if panicked {
		return nil, false, "operation_panicked", "playbook panicked"
	}
	if firstUnknown != nil {
		return firstUnknown, false, "outcome_unknown", "playbook contains unknown step outcome"
	}
	if gateErr != nil {
		return nil, false, PickIf(errors.Is(gateErr, gate.ErrGateHalted), "gate_halted", "playbook_failed"), gateErr.Error()
	}
	ok := valid && (status == playbook.NodeStatusSucceeded || status == playbook.NodeStatusChanged)
	return nil, ok, "", "completed"
}

// SummarizeNodePlaybookTerminal 汇总单节点全部步骤记录以发射节点级 OperationCompletedEvent。
func SummarizeNodePlaybookTerminal(records []playbook.StepExecutionRecord) (execution.ExecutionOutcome, bool, string, string) {
	for _, rec := range records {
		if rec.IsOutcomeUnknown() {
			out, _ := rec.Outcome().Get()
			return out, false, "outcome_unknown", rec.Message()
		}
	}
	for _, rec := range records {
		if rec.Status() == playbook.StepStatusFailed || rec.Status() == playbook.StepStatusAborted {
			return nil, false, "playbook_node_failed", rec.Message()
		}
	}
	return nil, true, "", "completed"
}

// AbortReasonForContext 生成被中止步骤的规范英文原因文本。
func AbortReasonForContext(halted, aborted bool, ctxErr error) string {
	switch {
	case halted:
		return "aborted: gate halted"
	case aborted:
		return "aborted: playbook on_error=abort triggered"
	case ctxErr != nil:
		return "aborted: " + ctxErr.Error()
	default:
		return "aborted"
	}
}
