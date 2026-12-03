package assetfmt

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// HostsProbeFlags 保存 `hosts probe` 的全部解析参数（支持单目标与批量选择器、--privilege、--save、--concurrency）。
type HostsProbeFlags struct {
	Common       clikit.CommonFlags
	CLIOpts      option.OptionLayer
	AllNodes     bool
	Nodes        []string
	Tags         []inventory.Tag
	ExcludeNodes []string
	ExcludeTags  []inventory.Tag
	Privilege    bool
	Save         bool
	Concurrency  int
	Timeout      algebraic.Option[algebraic.Duration]
	Pos          []string
}

// HasInclusionSelector 报告是否指定了任一包含型批量节点选择器（--all/--nodes/--tags）。
func (f HostsProbeFlags) HasInclusionSelector() bool {
	return f.AllNodes || len(f.Nodes) > 0 || len(f.Tags) > 0
}

// HasExcludeSelector 报告是否指定了任一排除型选择器（--exclude-nodes/--exclude-tags）。
func (f HostsProbeFlags) HasExcludeSelector() bool {
	return len(f.ExcludeNodes) > 0 || len(f.ExcludeTags) > 0
}

// HasBatchSelector 报告是否指定了任一包含型或排除型批量节点选择器。
func (f HostsProbeFlags) HasBatchSelector() bool {
	return f.HasInclusionSelector() || f.HasExcludeSelector()
}

// ParseHostsProbeFlags 委托 cliflag.Parse(HostsLeafSpec("probe"), args) 解析 `hosts probe` 全部标志
// （含 8 项 OpenSSH 长别名与布尔 `--privilege`），单趟保序回放并校验目标互斥与非空约束。
func ParseHostsProbeFlags(args []string) (HostsProbeFlags, error) {
	f := HostsProbeFlags{CLIOpts: option.UnsetOptionLayer(), Concurrency: 5}
	pos, err := ParseSpecFlags(HostsLeafSpec("probe"), args, true, &f.Common, func(occ cliflag.Occurrence) error {
		return applyHostsProbeOccurrence(occ, &f)
	})
	if err != nil || f.Common.ShowHelp {
		return f, err
	}
	f.Pos = pos
	if err := validateHostsProbeFlags(&f); err != nil {
		return HostsProbeFlags{}, err
	}
	return f, nil
}

func applyHostsProbeOccurrence(occ cliflag.Occurrence, f *HostsProbeFlags) error {
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &f.CLIOpts); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "all":
		f.AllNodes = occ.BoolVal
	case "privilege":
		f.Privilege = occ.BoolVal
	case "save":
		f.Save = occ.BoolVal
	case "nodes":
		return appendTargetExprsCSV("--nodes", occ.Value, &f.Nodes)
	case "exclude-nodes":
		return appendTargetExprsCSV("--exclude-nodes", occ.Value, &f.ExcludeNodes)
	case "tags":
		return ParseTagsCSV("--tags", occ.Value, &f.Tags)
	case "exclude-tags":
		return ParseTagsCSV("--exclude-tags", occ.Value, &f.ExcludeTags)
	case "concurrency":
		n, err := clikit.ParsePositiveInt("--concurrency", occ.Value)
		if err != nil {
			return err
		}
		f.Concurrency = n
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", occ.Value)
		if err != nil {
			return err
		}
		f.Timeout = algebraic.Some(d)
	default:
		return UnknownFlagErr(occ)
	}
	return nil
}

func appendTargetExprsCSV(flagName, raw string, dst *[]string) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	*dst = append(*dst, items...)
	return nil
}

func validateHostsProbeFlags(f *HostsProbeFlags) error {
	if len(f.Pos) > 0 && f.HasBatchSelector() {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsProbeTargetConflict)
	}
	if len(f.Pos) > 1 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts probe"), i18n.Int("count", 1), i18n.Str("usage", "<target>"))
	}
	if len(f.Pos) == 1 {
		f.Pos[0] = strings.TrimSpace(f.Pos[0])
		if f.Pos[0] == "" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsProbeMissingTarget)
		}
	} else if !f.HasInclusionSelector() {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsProbeMissingTarget)
	}
	if err := f.CLIOpts.Validate(); err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return nil
}

func parsePositiveUintFlag(flagName, raw string, bitSize int) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, bitSize)
	if err != nil || v == 0 {
		return 0, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidPositiveInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

// ParseUint32Flag 解析正整数 uint32 标志（用于 Argon2id --kdf-time / --kdf-memory）。
func ParseUint32Flag(flagName, raw string) (uint32, error) {
	v, err := parsePositiveUintFlag(flagName, raw, 32)
	return uint32(v), err
}

// ParseUint8Flag 解析正整数 uint8 标志（用于 Argon2id --kdf-threads）。
func ParseUint8Flag(flagName, raw string) (uint8, error) {
	v, err := parsePositiveUintFlag(flagName, raw, 8)
	return uint8(v), err
}

// BuildChallengeRule 按 --rule-kind 与对应参数构造不可变封闭和类型 inventory.ChallengeRule。
func BuildChallengeRule(
	kindRaw string,
	meta inventory.ChallengeRuleMeta,
	secretRefRaw string,
	commandRaw string,
	cmdArgs []string,
	timeout algebraic.Option[algebraic.Duration],
) (inventory.ChallengeRule, error) {
	kind, err := inventory.ParseChallengeRuleKind(strings.ToLower(strings.TrimSpace(kindRaw)))
	if err != nil {
		return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--rule-kind"), i18n.Str("allowed", "secret_ref|command|login_password|totp"), i18n.BoundStr("value", kindRaw))
	}
	switch kind {
	case inventory.ChallengeRuleKindSecretRef, inventory.ChallengeRuleKindTOTP:
		return buildSecretChallengeRule(kind, meta, secretRefRaw)
	case inventory.ChallengeRuleKindCommand:
		return buildCommandChallengeRule(meta, commandRaw, cmdArgs, timeout)
	case inventory.ChallengeRuleKindLoginPassword:
		rule, cErr := inventory.NewRuleLoginPassword(meta)
		return rule, wrapChallengeRuleErr(cErr)
	default:
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--rule-kind"), i18n.Str("allowed", "secret_ref|command|login_password|totp"), i18n.BoundStr("value", kindRaw))
	}
}

func buildSecretChallengeRule(kind inventory.ChallengeRuleKind, meta inventory.ChallengeRuleMeta, secretRefRaw string) (inventory.ChallengeRule, error) {
	ref, err := ParseSecretRefField(secretRefRaw)
	if err != nil {
		return nil, err
	}
	if kind == inventory.ChallengeRuleKindTOTP {
		rule, cErr := inventory.NewRuleTOTP(meta, ref)
		return rule, wrapChallengeRuleErr(cErr)
	}
	rule, cErr := inventory.NewRuleSecretRef(meta, ref)
	return rule, wrapChallengeRuleErr(cErr)
}

func buildCommandChallengeRule(meta inventory.ChallengeRuleMeta, commandRaw string, cmdArgs []string, timeout algebraic.Option[algebraic.Duration]) (inventory.ChallengeRule, error) {
	if strings.TrimSpace(commandRaw) == "" {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-challenge"), i18n.Str("flag", "--command"))
	}
	rule, cErr := inventory.NewRuleCommand(meta, commandRaw, cmdArgs, timeout)
	return rule, wrapChallengeRuleErr(cErr)
}

func wrapChallengeRuleErr(err error) error {
	if err == nil {
		return nil
	}
	return domi18n.WrapSentinel(clikit.ErrUsage, err)
}

// ParseOptionalRefOrDefaultStore 解析可选 --ref 或 --store；两者均未指定时默认落位 "offline" 存储，两者同时指定时报错。
func ParseOptionalRefOrDefaultStore(refRaw, storeRaw string) (ref secret.Ref, store string, err error) {
	tRef, tStore := strings.TrimSpace(refRaw), strings.TrimSpace(storeRaw)
	if tRef != "" && tStore != "" {
		return ref, "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--ref"), i18n.Str("flag_b", "--store"))
	}
	if tRef != "" {
		parsed, pErr := ParseSecretRefField(tRef)
		if pErr != nil {
			return ref, "", pErr
		}
		return parsed, "", nil
	}
	if tStore == "" {
		return ref, "offline", nil
	}
	return ref, tStore, nil
}

// PrivilegeMethodToPolicyKind 将探测得到的具体 PrivilegeMethod 映射为节点持久化的 PrivilegePolicyKind。
func PrivilegeMethodToPolicyKind(m engine.PrivilegeMethod) inventory.PrivilegePolicyKind {
	switch m {
	case engine.PrivilegeMethodSudo:
		return inventory.PrivilegePolicySudo
	case engine.PrivilegeMethodSu:
		return inventory.PrivilegePolicySu
	case engine.PrivilegeMethodDoas:
		return inventory.PrivilegePolicyDoas
	default:
		return inventory.PrivilegePolicyInvalid
	}
}
