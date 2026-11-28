package xformutil

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"golang.org/x/crypto/ssh"
)

// ValidStringEnum 约束支持 IsValid() 失败关闭校验的字符串枚举类型。
type ValidStringEnum interface {
	~string
	IsValid() bool
}

// EnumString 返回枚举的规范字符串表示；无效零值返回 "invalid"。
func EnumString[T ValidStringEnum](v T) string {
	if !v.IsValid() {
		return "invalid"
	}
	return string(v)
}

// AppendEnumText 将合法枚举值追加写入字节切片；无效值失败关闭报错。
func AppendEnumText[T ValidStringEnum](b []byte, v T, kind string) ([]byte, error) {
	if !v.IsValid() {
		return nil, domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonUnknownValue, domi18n.BoundStr("kind", kind), domi18n.BoundStr("value", string(v)))
	}
	return append(b, v...), nil
}

// UnmarshalEnumText 解析并校验字符串枚举值；非法值将接收者重置为零值并失败关闭报错。
func UnmarshalEnumText[T ValidStringEnum](dst *T, text []byte, kind string) error {
	if dst == nil {
		return domi18n.ErrNilReceiver
	}
	v := T(text)
	if !v.IsValid() {
		var zero T
		*dst = zero
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonUnknownValue, domi18n.BoundStr("kind", kind), domi18n.BoundStr("value", string(text)))
	}
	*dst = v
	return nil
}

// CollectOfflineKeyFiles 按存储名字典序提取 VaultConfigDTO 中全部 key_file 离线库的密钥文件路径。
func CollectOfflineKeyFiles(vault *yamlcodec.VaultConfigDTO) []string {
	if vault == nil || len(vault.Stores) == 0 {
		return nil
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(vault.Stores)) {
		st := vault.Stores[name]
		if st.Kind == "offline_aead" && st.Unlock == "key_file" && strings.TrimSpace(st.KeyFile) != "" {
			out = append(out, st.KeyFile)
		}
	}
	return out
}

// ValidateHostID 使用 core/domain/inventory.ParseHostID 校验主机标识并叠加严格 ASCII 约束。
func ValidateHostID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseHostID(raw)
	return err
}

// ValidateIdentityID 使用 core/domain/inventory.ParseIdentityID 校验认证身份标识并叠加严格 ASCII 约束。
func ValidateIdentityID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseIdentityID(raw)
	return err
}

// ValidateNodeID 使用 core/domain/inventory.ParseNodeID 校验托管节点标识并叠加严格 ASCII 约束。
func ValidateNodeID(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseNodeID(raw)
	return err
}

// ValidateAlias 使用 core/domain/inventory.ParseAlias 校验主机/节点别名并叠加严格 ASCII 约束。
func ValidateAlias(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseAlias(raw)
	return err
}

// ValidateTag 使用 core/domain/inventory.ParseTag 校验节点标签与规则名并叠加严格 ASCII 约束。
func ValidateTag(raw string) error {
	if !IsStrictASCII(raw) {
		return inventory.ErrInvalidID
	}
	_, err := inventory.ParseTag(raw)
	return err
}

// ValidateSecretSegment 使用 core/domain/secret.NewRef 校验凭据库存储名或条目名片段合法性。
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

// LookupScopedOverride 优先按实体作用域键 "<kind>:<ownerID>/<oldVal>" 查找覆盖，未命中时回退 LookupOverride。
func LookupScopedOverride(overrides map[string]string, kind, ownerID, oldVal string) (string, bool) {
	if len(overrides) == 0 {
		return "", false
	}
	if v, ok := overrides[kind+":"+ownerID+"/"+oldVal]; ok {
		return v, true
	}
	return LookupOverride(overrides, kind, oldVal)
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

// RemapProxyJumpHost 将单跳代理主机名按节点 ID 或唯一无歧义节点别名映射至新 v2 标识。
func RemapProxyJumpHost(
	host string,
	nodeMap map[string]string,
	nodeAliasMap map[ScopedAliasKey]string,
	nodeAliasOwners map[string][]string,
) string {
	if mapped, ok := nodeMap[host]; ok {
		return mapped
	}
	if owners := nodeAliasOwners[host]; len(owners) == 1 {
		oldOwner := owners[0]
		if mappedAlias := nodeAliasMap[ScopedAliasKey{OwnerID: oldOwner, RawAlias: host}]; mappedAlias != "" {
			return mappedAlias
		}
		if newOwner := nodeMap[oldOwner]; newOwner != "" {
			return newOwner
		}
	}
	return host
}

// BuildNodeRemapLookup 构建旧 NodeID 与唯一无歧义旧节点别名 -> 新 v2 NodeID 的联动查找表（供 Playbook 转换使用）。
func BuildNodeRemapLookup(nodeMap map[string]string, nodeAliasOwners map[string][]string) map[string]string {
	out := make(map[string]string, len(nodeMap)+len(nodeAliasOwners))
	for oldID, newID := range nodeMap {
		if oldID != newID {
			out[oldID] = newID
		}
	}
	for oldAlias, owners := range nodeAliasOwners {
		if len(owners) != 1 {
			continue
		}
		if _, exists := out[oldAlias]; !exists {
			if newOwner := nodeMap[owners[0]]; newOwner != "" {
				out[oldAlias] = newOwner
			}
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
