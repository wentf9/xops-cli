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

type ValidStringEnum interface {
	~string
	IsValid() bool
}

func EnumString[T ValidStringEnum](v T) string {
	if !v.IsValid() {
		return "invalid"
	}
	return string(v)
}

func AppendEnumText[T ValidStringEnum](b []byte, v T, kind string) ([]byte, error) {
	if !v.IsValid() {
		return nil, domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonUnknownValue, domi18n.BoundStr("kind", kind), domi18n.BoundStr("value", string(v)))
	}
	return append(b, v...), nil
}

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

func LookupScopedOverride(overrides map[string]string, kind, ownerID, oldVal string) (string, bool) {
	if len(overrides) == 0 {
		return "", false
	}
	if v, ok := overrides[kind+":"+ownerID+"/"+oldVal]; ok {
		return v, true
	}
	return LookupOverride(overrides, kind, oldVal)
}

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

func ParseAuthorizedKeyFingerprint(pubBytes []byte) (zero inventory.KeyFingerprint, err error) {
	pubKey, _, _, _, parseErr := ssh.ParseAuthorizedKey(pubBytes)
	if parseErr != nil {
		return zero, parseErr
	}
	return inventory.ParseKeyFingerprint(ssh.FingerprintSHA256(pubKey))
}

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

type TransferBuildResult struct {
	Action      playbook.StepAction
	InvalidPath bool
	InvalidMode bool
}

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
