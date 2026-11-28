package xformutil

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"golang.org/x/crypto/ssh"
)

// ValidateHostID、ValidateIdentityID、ValidateNodeID、ValidateAlias、ValidateTag 与 ValidateSecretSegment
// 统一使用 core/domain/{inventory,secret} 真实解析器并叠加严格 ASCII 约束。
func ValidateHostID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseHostID(raw)
	return err
}

func ValidateIdentityID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseIdentityID(raw)
	return err
}

func ValidateNodeID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseNodeID(raw)
	return err
}

func ValidateAlias(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseAlias(raw)
	return err
}

func ValidateTag(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseTag(raw)
	return err
}

func ValidateSecretSegment(raw string) error {
	_, err := secret.NewRef(raw, "item")
	return err
}

// LookupOverride 按 "<kind>:<oldVal>" 优先、"<oldVal>" 回退查找用户显式 IDOverrides。
func LookupOverride(overrides map[string]string, kind, oldVal string) (string, bool) {
	if len(overrides) == 0 {
		return "", false
	}
	if v, ok := overrides[kind+":"+oldVal]; ok {
		return v, true
	}
	if v, ok := overrides[oldVal]; ok {
		return v, true
	}
	return "", false
}

// CollectUniqueSortedTags 确定性提取全部旧节点使用的非空标签并按字典序去重返回。
func CollectUniqueSortedTags(nodes map[string]legacyschema.LegacyNode) []string {
	seen := make(map[string]bool)
	var allTags []string
	for _, oldID := range slices.Sorted(maps.Keys(nodes)) {
		for _, t := range nodes[oldID].Tags {
			if t != "" && !seen[t] {
				seen[t] = true
				allTags = append(allTags, t)
			}
		}
	}
	slices.Sort(allTags)
	return allTags
}

// RemapProxyJumpHost 将单跳代理主机名按节点 ID 或节点别名映射至新 v2 标识。
func RemapProxyJumpHost(host string, nodeMap, nodeAliasMap, nodeAliasOwner map[string]string) string {
	if mapped, ok := nodeMap[host]; ok {
		return mapped
	}
	if mappedAlias, ok := nodeAliasMap[host]; ok {
		if mappedAlias != "" {
			return mappedAlias
		}
		if owner, okOwner := nodeAliasOwner[host]; okOwner {
			return owner
		}
	}
	return host
}

// BuildNodeRemapLookup 构建旧 NodeID/别名 -> 新 v2 NodeID 的联动查找表（供 Playbook 转换使用）。
func BuildNodeRemapLookup(nodeMap, nodeAliasOwner map[string]string) map[string]string {
	out := make(map[string]string, len(nodeMap)+len(nodeAliasOwner))
	for oldID, newID := range nodeMap {
		if oldID != newID {
			out[oldID] = newID
		}
	}
	for oldAlias, ownerID := range nodeAliasOwner {
		if _, exists := out[oldAlias]; !exists {
			out[oldAlias] = ownerID
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// BuildDiffMap 返回新旧值不同的映射子集；无变化时返回 nil。
func BuildDiffMap(src map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range src {
		if k != v {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ParseAuthorizedKeyFingerprint 从 .pub 公钥字节解析并计算合法 v2 SHA256 KeyFingerprint。
func ParseAuthorizedKeyFingerprint(pubBytes []byte) (zero inventory.KeyFingerprint, err error) {
	pubKey, _, _, _, parseErr := ssh.ParseAuthorizedKey(pubBytes)
	if parseErr != nil {
		return zero, parseErr
	}
	return inventory.ParseKeyFingerprint(ssh.FingerprintSHA256(pubKey))
}

// LookupManualFingerprint 按旧或新 IdentityID 查找手工指定的合法 KeyFingerprint。
func LookupManualFingerprint(m map[string]inventory.KeyFingerprint, oldID, newID string) algebraic.Option[inventory.KeyFingerprint] {
	if len(m) == 0 {
		return algebraic.None[inventory.KeyFingerprint]()
	}
	if fp, found := m[oldID]; found && fp.IsValid() {
		return algebraic.Some(fp)
	}
	if fp, found := m[newID]; found && fp.IsValid() {
		return algebraic.Some(fp)
	}
	return algebraic.None[inventory.KeyFingerprint]()
}

// DerivePlaybookIdentity 根据旧 Playbook 名称与来源路径派生合法 v2 PlaybookID 与展示名称。
func DerivePlaybookIdentity(rawName, sourceName string) (zero playbook.PlaybookID, name string, err error) {
	displayName := strings.TrimSpace(rawName)
	if displayName == "" {
		displayName = BaseFileNameStem(sourceName)
	}
	if displayName == "" {
		displayName = "migrated-playbook"
	}
	slug := DerivePlaybookSlug(rawName, sourceName, "playbook")
	id, pErr := playbook.ParsePlaybookID(slug)
	if pErr != nil {
		return zero, "", pErr
	}
	return id, displayName, nil
}

// AllocateStepID 为 Playbook 单步分配不碰撞的合法 v2 StepID。
func AllocateStepID(idx int, stepName string, usedIDs map[string]bool) algebraic.Option[playbook.StepID] {
	base := DerivePlaybookSlug(stepName, "", "step-"+strconv.Itoa(idx+1))
	allocated, err := AllocateUniqueIdent(base, "step", false, func(cand string) error {
		_, pErr := playbook.ParseStepID(cand)
		return pErr
	}, usedIDs)
	if err != nil {
		return algebraic.None[playbook.StepID]()
	}
	sid, err := playbook.ParseStepID(allocated)
	if err != nil {
		return algebraic.None[playbook.StepID]()
	}
	return algebraic.Some(sid)
}

// BuildStepPrivilegeOpt 将旧步骤级 sudo 覆盖指针转换为 v2 可选 PrivilegePolicy（仅在覆盖 settings.sudo 时产出）。
func BuildStepPrivilegeOpt(stepSudo *bool, settingsSudo bool) algebraic.Option[inventory.PrivilegePolicy] {
	if stepSudo == nil {
		return algebraic.None[inventory.PrivilegePolicy]()
	}
	if *stepSudo {
		if p, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo}); err == nil {
			return algebraic.Some(p)
		}
	} else if settingsSudo {
		if p, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone}); err == nil {
			return algebraic.Some(p)
		}
	}
	return algebraic.None[inventory.PrivilegePolicy]()
}

// TransferBuildResult 封装 copy/template 步骤动作构造结果与精确失败类别（无裸 bool 吞错）。
type TransferBuildResult struct {
	Action      playbook.StepAction
	InvalidPath bool
	InvalidMode bool
}

// BuildTransferStepAction 构造 v2 StepCopy 或 StepTemplate，严格校验本地源路径、远端目标路径与可选八进制权限。
func BuildTransferStepAction(isTemplate bool, srcRaw, destRaw, modeRaw string) TransferBuildResult {
	srcPath, srcErr := pathalg.ParseLocalSourcePath(srcRaw)
	destPath, destErr := pathalg.ParseRemotePath(destRaw)
	if srcErr != nil || destErr != nil {
		return TransferBuildResult{InvalidPath: true}
	}
	modeOpt, modeErr := parseOptionalPlaybookMode(modeRaw)
	if modeErr != nil {
		return TransferBuildResult{InvalidMode: true}
	}
	if isTemplate {
		act, err := playbook.NewStepTemplate(playbook.StepTemplateSpec{
			Source: srcPath, SymlinkPolicy: pathalg.SymlinkReject, Dest: destPath,
			Mode: modeOpt, Overwrite: true, Atomic: true,
		})
		if err != nil {
			return TransferBuildResult{InvalidPath: true}
		}
		return TransferBuildResult{Action: act}
	}
	act, err := playbook.NewStepCopy(playbook.StepCopySpec{
		Source: srcPath, SymlinkPolicy: pathalg.SymlinkReject, Dest: destPath,
		Mode: modeOpt, Overwrite: true, Atomic: true,
	})
	if err != nil {
		return TransferBuildResult{InvalidPath: true}
	}
	return TransferBuildResult{Action: act}
}

func parseOptionalPlaybookMode(raw string) (algebraic.Option[playbook.FileMode], error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.None[playbook.FileMode](), nil
	}
	m, err := playbook.ParseFileMode(trimmed)
	if err != nil {
		return algebraic.None[playbook.FileMode](), err
	}
	return algebraic.Some(m), nil
}
