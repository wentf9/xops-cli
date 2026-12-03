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
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// TargetMeta 是供纯规划/摘要/路径收集函数使用的轻量只读节点投影，与父包 TargetNode 解耦。
type TargetMeta struct {
	NodeID               inventory.NodeID
	PolicySubjects       []string
	Plan                 plan.SealedConnectionPlan
	Tags                 []inventory.Tag
	DefaultProfile       algebraic.Option[execution.LaunchProfile]
	Privilege            algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
}

// CanonicalizePolicySubjects 规范化单目标的策略求值主体列表（恒包含规范槽位 NodeID，过滤合法 security.IsValidNodeID 并保序去重）。
func CanonicalizePolicySubjects(nodeID inventory.NodeID, raw []string) []string {
	seen := make(map[string]bool, 1+len(raw))
	out := make([]string, 0, 1+len(raw))
	if nodeID.IsValid() {
		id := nodeID.String()
		seen[id] = true
		out = append(out, id)
	}
	for _, s := range raw {
		if s == "" || seen[s] || !security.IsValidNodeID(s) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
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
// 使两步审批信封锚定精确的目标主机列表、每跳连接计划及节点级 DefaultProfile（零门控前抽熵漂移）。
func DigestTargetPlans(targets []TargetMeta) (security.Digest, error) {
	h := sha256.New()
	writeLenPrefixed(h, BatchPlansDigestDomainTag)
	writeUint64BE(h, uint64(len(targets)))
	for _, t := range targets {
		writeLenPrefixed(h, t.NodeID.String())
		writeLenPrefixed(h, t.Plan.PlanDigest().String())
		if err := writeOptionalLaunchProfile(h, t.DefaultProfile); err != nil {
			var zero security.Digest
			return zero, err
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func writeOptionalLaunchProfile(w io.Writer, opt algebraic.Option[execution.LaunchProfile]) error {
	p, ok := opt.Get()
	if !ok {
		writeLenPrefixed(w, "none")
		return nil
	}
	var buf bytes.Buffer
	if err := p.WriteCanonical(&buf); err != nil {
		return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.DefaultProfile"))
	}
	writeLenPrefixed(w, "some")
	writeUint64BE(w, uint64(buf.Len()))
	_, _ = w.Write(buf.Bytes())
	return nil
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

// ExtractNodeIDStrings 提取目标集合全部节点的槽位 NodeID 与 PolicySubjects 并排序去重，
// 供门控 OperationBinding.NodeIDs 统一执行 guardrail.node_overrides 折叠（封堵多用户合成 ID、非 22 端口与裸 IP 绕过）。
func ExtractNodeIDStrings(targets []TargetMeta) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.NodeID.IsValid() {
			out = append(out, t.NodeID.String())
		}
		for _, subj := range t.PolicySubjects {
			if subj != "" && security.IsValidNodeID(subj) {
				out = append(out, subj)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SingleTargetMeta 在仅存在单一目标节点时返回其主槽位节点 ID 与末跳端点供门控绑定填充。
func SingleTargetMeta(targets []TargetMeta, _ []string) (string, algebraic.Option[netaddr.Endpoint]) {
	if len(targets) != 1 {
		return "", algebraic.None[netaddr.Endpoint]()
	}
	primary := targets[0].NodeID.String()
	if hop, ok := targets[0].Plan.Target(); ok {
		return primary, algebraic.Some(hop.Endpoint())
	}
	return primary, algebraic.None[netaddr.Endpoint]()
}

// FormatLaunchProfile 格式化远端启动配置为确定性短串（dialect/interpreter/login_mode）。
func FormatLaunchProfile(p execution.LaunchProfile) string {
	d := "unset"
	if v, ok := p.DialectOption().Get(); ok {
		d = v.String()
	}
	return d + "/" + p.Interpreter().String() + "/" + p.LoginMode().String()
}

// ResolvePlaybookProfile 按 7 级严格确定性合并律（CLI > Playbook step > Playbook settings > Node > Profiles > Global > server，
// 其中 nodeProf 已承载 Node > Profiles 组合结果）求解 Playbook 命令步骤生效的远端启动配置。
func ResolvePlaybookProfile(
	cliProf, stepProf, settingsProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile],
) execution.LaunchProfile {
	for _, cand := range [...]algebraic.Option[execution.LaunchProfile]{cliProf, stepProf, settingsProf, nodeProf, globalProf} {
		if p, ok := cand.Get(); ok && p.IsValid() {
			return p
		}
	}
	return execution.DefaultServerLaunchProfile()
}

// ResolveScriptProfile 按 7 级合并律求解脚本步骤的有效启动配置：
// 若最终命中 server 解释器，则按外层方言确定性升格为可执行脚本的显式解释器（默认 POSIX sh）。
func ResolveScriptProfile(
	cliProf, stepProf, settingsProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile],
) execution.LaunchProfile {
	prof := ResolvePlaybookProfile(cliProf, stepProf, settingsProf, nodeProf, globalProf)
	if prof.Interpreter() != execution.InterpreterServer {
		return prof
	}
	switch prof.Dialect() {
	case execution.DialectFish:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit}); err == nil {
			return p
		}
	case execution.DialectCsh:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit}); err == nil {
			return p
		}
	case execution.DialectPowerShell:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectPowerShell), Interpreter: execution.InterpreterPwsh, Login: execution.LoginModeInherit}); err == nil {
			return p
		}
	case execution.DialectCmd:
		return prof
	}
	if posixSH, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit); err == nil {
		return posixSH
	}
	return prof
}

// ResolvePlaybookConcurrency 按 CLI > Playbook settings > 服务默认值的优先级解析并发度；
// 若请求为负值则原样保留以由上层校验拒绝。
func ResolvePlaybookConcurrency(reqConc int, settings algebraic.Option[playbook.PlaybookSettings], svcDefault int) int {
	if reqConc != 0 {
		return reqConc
	}
	if st, ok := settings.Get(); ok {
		if c, hasC := st.Concurrency().Get(); hasC {
			return int(c)
		}
	}
	return svcDefault
}

// ResolvePlaybookTimeout 按 CLI > Playbook settings > None 的优先级解析 Playbook 级超时配置。
func ResolvePlaybookTimeout(reqTimeout algebraic.Option[algebraic.Duration], settings algebraic.Option[playbook.PlaybookSettings]) algebraic.Option[algebraic.Duration] {
	if reqTimeout.IsSome() {
		return reqTimeout
	}
	if st, ok := settings.Get(); ok {
		return st.Timeout()
	}
	return algebraic.None[algebraic.Duration]()
}

// EffectiveBatchCommand 按 ExecutionOverride > Node > Global > server 优先级派生节点级命令/脚本计划：
//   - 入口先全量校验所有非空可选配置（overrideProf/nodeProf/globalProf）的 IsValid()，非法零值立即失败关闭（ADR-022 R-M12）；
//   - PlanKindCommand：显式 ExecutionOverride 压过 Node/Global，否则仅当 base 为 server 默认配置时按继承链派生；
//   - PlanKindScript：拒绝 PTY；显式 ExecutionOverride 经 ResolveScriptProfile 覆写配置（并将 server 升格为显式脚本解释器），
//     无覆写时若 Node > Global 指定了与 base 不同的有效外层启动方言，自动经 WithOuterDialect 重投影外层方言（保留脚本解释器与 Argv，不兼容组合失败关闭）。
func EffectiveBatchCommand(base execution.CommandPlan, overrideProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile]) (execution.CommandPlan, error) {
	for _, cand := range [...]algebraic.Option[execution.LaunchProfile]{overrideProf, nodeProf, globalProf} {
		if p, ok := cand.Get(); ok && !p.IsValid() {
			return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
		}
	}
	switch base.Kind() {
	case execution.PlanKindCommand:
		return effectiveBatchCommandMode(base, overrideProf, nodeProf, globalProf)
	case execution.PlanKindScript:
		return effectiveBatchScriptMode(base, overrideProf, nodeProf, globalProf)
	default:
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan.Kind"))
	}
}

func effectiveBatchCommandMode(base execution.CommandPlan, overrideProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile]) (execution.CommandPlan, error) {
	var prof execution.LaunchProfile
	if ov, hasOverride := overrideProf.Get(); hasOverride {
		prof = ov
	} else {
		if !base.Profile().Equal(execution.DefaultServerLaunchProfile()) {
			return base, nil
		}
		none := algebraic.None[execution.LaunchProfile]()
		prof = ResolvePlaybookProfile(none, none, none, nodeProf, globalProf)
	}
	if prof.Equal(base.Profile()) {
		return base, nil
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: base.Kind(), Profile: prof, Command: base.Command(), Argv: base.Argv(),
		WorkDir: base.WorkDir(), Env: base.Env(), Timeout: base.Timeout(),
		MaxOutputBytes: algebraic.Some(base.MaxOutputBytes()), PTY: base.PTY(),
	})
}

func effectiveBatchScriptMode(base execution.CommandPlan, overrideProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile]) (execution.CommandPlan, error) {
	if base.PTY() {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY"))
	}
	none := algebraic.None[execution.LaunchProfile]()
	if overrideProf.IsSome() {
		prof := ResolveScriptProfile(overrideProf, none, none, nodeProf, globalProf)
		if prof.Equal(base.Profile()) {
			return base, nil
		}
		return execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind: execution.PlanKindScript, Profile: prof, Command: base.Command(), Argv: base.Argv(),
			WorkDir: base.WorkDir(), Env: base.Env(), Timeout: base.Timeout(),
			MaxOutputBytes: algebraic.Some(base.MaxOutputBytes()), PTY: false,
		})
	}
	// 无显式 ExecutionOverride 时，按 Node > Global 求解节点外层方言并自动重投影，
	// 完整保留脚本解释器与位置参数 Argv，且在落入不兼容节点方言（如 cmd）时失败关闭。
	eff := ResolvePlaybookProfile(none, none, none, nodeProf, globalProf)
	if d := eff.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != base.Profile().Dialect() {
		return base.WithOuterDialect(d)
	}
	return base, nil
}

// FilterSendEnv 按末跳传输策略的 SendEnv 通配规则过滤本机环境变量。
func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	if filter := targetHop.Transport().SendEnv(); !filter.IsUnset() && env != nil {
		return filter.Filter(env.Environ())
	}
	return nil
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
