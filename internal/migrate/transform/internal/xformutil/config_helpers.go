package xformutil

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

// OrderLegacyStores 将 defaultStore 排在最前，其余按字典序排列，确保主离线库获得首选目标路径与密钥路径。
func OrderLegacyStores(stores map[string]legacyschema.LegacyStoreConfig, defaultStore string) []string {
	keys := slices.Sorted(maps.Keys(stores))
	if defaultStore == "" {
		return keys
	}
	idx := slices.Index(keys, defaultStore)
	if idx <= 0 {
		return keys
	}
	ordered := make([]string, 0, len(keys))
	ordered = append(ordered, defaultStore)
	ordered = append(ordered, keys[:idx]...)
	ordered = append(ordered, keys[idx+1:]...)
	return ordered
}

// PositiveDurationPtr 将严格大于零的可选时长转为 DTO 指针；未设置或非正时返回 nil。
func PositiveDurationPtr(opt algebraic.Option[algebraic.Duration]) *algebraic.Duration {
	d, ok := opt.Get()
	if !ok || !d.IsPositive() {
		return nil
	}
	cp := d
	return &cp
}

// ChooseOfflinePath 为离线 AEAD 存储确定独立目录路径（不覆写或复用已有冲突目录）。
func ChooseOfflinePath(newName, legacyPath, targetDir string, idx int) string {
	if strings.TrimSpace(targetDir) != "" {
		return DeriveDistinctDirPath(targetDir, newName, idx)
	}
	if strings.TrimSpace(legacyPath) != "" {
		return legacyPath
	}
	return DeriveDistinctDirPath("", newName, idx)
}

// IgnoredMCPFields 返回旧版 mcp 配置段中已设值但 v2 已移除的 14 项细粒度超时/限流字段名列表。
func IgnoredMCPFields(m *legacyschema.LegacyMCPConfig) []string {
	if m == nil {
		return nil
	}
	var out []string
	for _, f := range [8]struct{ name, val string }{
		{"body_timeout", m.BodyTimeout},
		{"stream_idle_timeout", m.StreamIdleTimeout},
		{"tool_timeout", m.ToolTimeout},
		{"session_timeout", m.SessionTimeout},
		{"transfer_start_window", m.TransferStartWindow},
		{"transfer_retention", m.TransferRetention},
		{"transfer_timeout", m.TransferTimeout},
		{"commit_timeout", m.CommitTimeout},
	} {
		if strings.TrimSpace(f.val) != "" {
			out = append(out, f.name)
		}
	}
	for _, f := range [6]struct {
		name string
		set  bool
	}{
		{"max_requests", m.MaxRequests != nil},
		{"max_file_bytes", m.MaxFileBytes != nil},
		{"max_active_transfers", m.MaxActiveTransfers != nil},
		{"max_transfers_per_target", m.MaxTransfersPerTarget != nil},
		{"max_ready_transfers", m.MaxReadyTransfers != nil},
		{"max_transfer_records", m.MaxTransferRecords != nil},
	} {
		if f.set {
			out = append(out, f.name)
		}
	}
	return out
}

// IsEmptyMCPDTO 报告 MCPConfigDTO 所有字段是否均为空/未设置。
func IsEmptyMCPDTO(d *yamlcodec.MCPConfigDTO) bool {
	return d == nil || (d.Transport == "" && d.Listen == "" && d.PublicURL == "" &&
		d.TransferRoot == "" && d.ArtifactRoot == "" && d.AllowNonLoopback == nil &&
		len(d.AllowedOrigins) == 0 && len(d.AllowedHosts) == 0 &&
		d.HeaderTimeout == nil && d.ShutdownTimeout == nil &&
		d.MaxSessions == nil && d.MaxTrackedHandles == nil &&
		d.MaxAuthConcurrency == nil && d.MaxMessageBytes == nil &&
		d.HTTPChunkSize == nil && d.PruneSupersededJournals == nil &&
		d.FailOnCorruptJournal == nil && d.Auth == nil)
}

// ScopedAliasKey 以 (旧实体 ID, 旧原始别名) 复合键严格隔离不同实体的别名重映射记录，
// 防止跨实体同名旧别名或与实体自身同名的冗余别名互相污染。
type ScopedAliasKey struct {
	OwnerID  string
	RawAlias string
}

// CollectMappedAliases 按实体作用域映射并规范排序去重别名列表，同时剔除与实体自身新 ID 冲突的条目。
func CollectMappedAliases(ownerOldID string, raw []string, selfNewID string, aliasMap map[ScopedAliasKey]string) []string {
	if len(raw) == 0 {
		return nil
	}
	var out []string
	for _, a := range raw {
		if a == "" {
			continue
		}
		mapped := aliasMap[ScopedAliasKey{OwnerID: ownerOldID, RawAlias: a}]
		if mapped == "" || mapped == selfNewID {
			continue
		}
		out = append(out, mapped)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CollectMappedTags 映射并规范排序去重节点标签列表。
func CollectMappedTags(raw []string, tagMap map[string]string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		if t == "" {
			continue
		}
		if mapped, ok := tagMap[t]; ok && mapped != "" {
			out = append(out, mapped)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// IndexHostToNode 建立旧/新主机 ID、主机别名与主机地址到新 v2 NodeID 的反向索引，供 Playbook targets.hosts 展开。
func IndexHostToNode(
	idx map[string][]string,
	oldHostID, newHostID, newNodeID string,
	legacyHosts map[string]legacyschema.LegacyHost,
	hostAliasMap map[ScopedAliasKey]string,
) {
	if newHostID == "" {
		return
	}
	add := func(k string) {
		if k != "" {
			idx[k] = append(idx[k], newNodeID)
		}
	}
	add(oldHostID)
	add(newHostID)
	if h, ok := legacyHosts[oldHostID]; ok {
		add(h.Address)
		for _, a := range h.Alias {
			add(a)
			if mapped := hostAliasMap[ScopedAliasKey{OwnerID: oldHostID, RawAlias: a}]; mapped != "" {
				add(mapped)
			}
		}
	}
}

// FinalizeHostToNodes 对反向索引内所有 NodeID 列表执行确定性排序去重。
func FinalizeHostToNodes(idx map[string][]string) {
	for k, list := range idx {
		slices.Sort(list)
		idx[k] = slices.Compact(list)
	}
}

// NodePrivilegeOutcome 汇总 6 态 LegacySudoMode 转换后的 DTO 与告警/阻断信号。
type NodePrivilegeOutcome struct {
	DTO                  *yamlcodec.PrivilegePolicyDTO
	UsedGlobal           bool
	NonSuEscalation      bool
	DroppedModeLabel     string
	InvalidPromptPattern string
}

// BuildNodePrivilegeDTO 映射 6 态 LegacySudoMode 并严格执行 v2 prompt_pattern 下推边界：
// 仅 su 继承节点或顶层 password_prompt_pattern；sudo/sudoer/auto/none/root 均禁止携带并记录丢弃模式标签。
func BuildNodePrivilegeDTO(node legacyschema.LegacyNode, globalPromptPattern string) NodePrivilegeOutcome {
	nodePat := strings.TrimSpace(node.PasswordPromptPattern)
	dropped := func(modeLabel string) string {
		if nodePat != "" {
			return modeLabel
		}
		return ""
	}
	switch node.SudoMode {
	case legacyschema.SudoModeInvalid:
		return NodePrivilegeOutcome{DroppedModeLabel: dropped("none")}
	case legacyschema.SudoModeNone, legacyschema.SudoModeRoot:
		return NodePrivilegeOutcome{
			DTO:              &yamlcodec.PrivilegePolicyDTO{Method: "none"},
			DroppedModeLabel: dropped(string(node.SudoMode)),
		}
	case legacyschema.SudoModeSudo:
		return NodePrivilegeOutcome{
			DTO:              &yamlcodec.PrivilegePolicyDTO{Method: "sudo", NonInteractive: false},
			NonSuEscalation:  true,
			DroppedModeLabel: dropped("sudo"),
		}
	case legacyschema.SudoModeSudoer:
		return NodePrivilegeOutcome{
			DTO:              &yamlcodec.PrivilegePolicyDTO{Method: "sudo", NonInteractive: true},
			NonSuEscalation:  true,
			DroppedModeLabel: dropped("sudo"),
		}
	case legacyschema.SudoModeAuto:
		return NodePrivilegeOutcome{
			DTO:              &yamlcodec.PrivilegePolicyDTO{Method: "auto"},
			NonSuEscalation:  true,
			DroppedModeLabel: dropped("auto"),
		}
	case legacyschema.SudoModeSu:
		return buildSuPrivilegeDTO(nodePat, globalPromptPattern)
	default:
		return NodePrivilegeOutcome{}
	}
}

func buildSuPrivilegeDTO(nodePat, globalPromptPattern string) NodePrivilegeOutcome {
	effectivePat := nodePat
	usedGlobal := false
	if effectivePat == "" && strings.TrimSpace(globalPromptPattern) != "" {
		effectivePat = strings.TrimSpace(globalPromptPattern)
		usedGlobal = true
	}
	dto := &yamlcodec.PrivilegePolicyDTO{Method: "su", PromptPattern: effectivePat}
	invalidPat := ""
	if effectivePat != "" {
		if _, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
			Method:        inventory.PrivilegePolicySu,
			PromptPattern: algebraic.Some(effectivePat),
		}); err != nil {
			invalidPat = effectivePat
			dto.PromptPattern = ""
		}
	}
	return NodePrivilegeOutcome{DTO: dto, UsedGlobal: usedGlobal, InvalidPromptPattern: invalidPat}
}

// BuildNodeProxyDTO 联动重映射旧节点 proxy_jump 并经 core/domain/option.ParseProxyJump 转为 v2 ProxyRouteDTO。
func BuildNodeProxyDTO(rawProxyJump string, remapHost func(string) string) (*yamlcodec.ProxyRouteDTO, error) {
	trimmed := strings.TrimSpace(rawProxyJump)
	if trimmed == "" {
		return nil, nil
	}
	rewritten := RewriteProxyJumpHops(trimmed, remapHost)
	route, err := option.ParseProxyJump(rewritten)
	if err != nil {
		return nil, err
	}
	switch v := route.(type) {
	case *option.ProxyDisabled:
		return &yamlcodec.ProxyRouteDTO{Kind: "disabled", Scope: "jump_only"}, nil
	case *option.ProxyJumpChain:
		hops := v.Hops().Slice()
		out := make([]string, len(hops))
		for i, h := range hops {
			out[i] = h.String()
		}
		return &yamlcodec.ProxyRouteDTO{Kind: "jump", Hops: out}, nil
	case *option.ProxyCommandSpec, *option.ProxyUnset:
		return nil, nil
	default:
		return nil, option.ErrInvalidOption
	}
}
