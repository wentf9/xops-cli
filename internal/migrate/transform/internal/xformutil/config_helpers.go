package xformutil

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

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

func PositiveDurationPtr(opt algebraic.Option[algebraic.Duration]) *algebraic.Duration {
	d, ok := opt.Get()
	if !ok || !d.IsPositive() {
		return nil
	}
	cp := d
	return &cp
}

func ChooseOfflinePath(newName, legacyPath, targetDir string, idx int) string {
	if strings.TrimSpace(targetDir) != "" {
		return DeriveDistinctDirPath(targetDir, newName, idx)
	}
	if strings.TrimSpace(legacyPath) != "" {
		return legacyPath
	}
	return DeriveDistinctDirPath("", newName, idx)
}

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

type ScopedAliasKey struct {
	OwnerID  string
	RawAlias string
}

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

func FinalizeHostToNodes(idx map[string][]string) {
	for k, list := range idx {
		slices.Sort(list)
		idx[k] = slices.Compact(list)
	}
}

type NodePrivilegeOutcome struct {
	DTO                  *yamlcodec.PrivilegePolicyDTO
	UsedGlobal           bool
	NonSuEscalation      bool
	DroppedModeLabel     string
	InvalidPromptPattern string
}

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
