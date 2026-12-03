// Package assetfmt 为 cmdasset 提供无环、无状态的 CLI 参数解析、领域值构造与结果格式化辅助。
//
// 核心架构边界（LayerEntry）：
//   - 仅依赖标准库、core/domain/**、core/engine、internal/entry/cli/{cliflag,clikit,clispec} 与 internal/i18n；
//   - 严禁导入 internal/host/**、core/osfs、core/ports 或回指 cmdasset；
//   - 全包零 init()、零可变包级 var、零裸 go、零 os.Exit、零 //nolint:。
package assetfmt

import (
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func requireRunnerCap[T any](runner clikit.SessionRunner, capName string) (zero T, err error) {
	c, ok := runner.(T)
	if !ok {
		return zero, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", capName))
	}
	return c, nil
}

// RequireInventoryClient 将 SessionRunner 断言为资产目录客户端能力，缺失时失败关闭。
func RequireInventoryClient(runner clikit.SessionRunner) (clikit.InventoryClient, error) {
	return requireRunnerCap[clikit.InventoryClient](runner, "InventoryClient")
}

// RequireVaultClient 将 SessionRunner 断言为凭据库客户端能力，缺失时失败关闭。
func RequireVaultClient(runner clikit.SessionRunner) (clikit.VaultClient, error) {
	return requireRunnerCap[clikit.VaultClient](runner, "VaultClient")
}

// UnknownFlagErr 返回针对未知标志 Occurrence 的规范 ErrUsage 用法错误。
func UnknownFlagErr(occ cliflag.Occurrence) error {
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
}

// LeafSpec 在父命令规格 parent 下按规范名或别名查找叶命令规格；未命中时安全回退至 parent。
func LeafSpec(parent cliflag.CommandSpec, sub string) cliflag.CommandSpec {
	if leaf, ok := cliflag.FindSubcommand(parent, sub); ok {
		return leaf
	}
	return parent
}

// HostsLeafSpec 返回 `xops hosts` 下指定二级子命令的精确 cliflag.CommandSpec（支持别名）。
func HostsLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Hosts(), sub) }

// HostsProfilesLeafSpec 返回 `xops hosts profiles` 下指定三级子命令的精确 cliflag.CommandSpec（支持别名）。
func HostsProfilesLeafSpec(sub string) cliflag.CommandSpec {
	return LeafSpec(clispec.HostsProfiles(), sub)
}

// VaultLeafSpec 返回 `xops creds`/`xops vault` 下指定二级子命令的精确 cliflag.CommandSpec（支持别名）。
func VaultLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Vault(), sub) }

// ConfigLeafSpec 返回 `xops config` 下指定二级子命令的精确 cliflag.CommandSpec。
func ConfigLeafSpec(sub string) cliflag.CommandSpec { return LeafSpec(clispec.Config(), sub) }

// ParseSpecFlags 委托 cliflag.Parse(spec, args) 解析叶命令标志并统一处理帮助短路（ADR-022 R-N7）：
//   - 命中独立 `-h`/`--help` 时先于业务回放调用 clikit.ResolveHelpCommon 补扫并校验 `--lang`/`--json`；
//   - 单趟按原始出现顺序先回放 CommonFlags，再将命令专属标志交由 apply 回调处理；
//   - allowPos 为 false 时拒绝任意位置参数（含 `--` 后位置词），保持严格失败关闭。
func ParseSpecFlags(
	spec cliflag.CommandSpec,
	args []string,
	allowPos bool,
	common *clikit.CommonFlags,
	apply func(occ cliflag.Occurrence) error,
) ([]string, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return nil, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return nil, hErr
		}
		*common = helpCommon
		return nil, nil
	}
	if err := replaySpecOccurrences(parsed.Occurrences, common, apply); err != nil {
		return nil, err
	}
	if !allowPos && len(parsed.Positionals) > 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return parsed.Positionals, nil
}

func replaySpecOccurrences(occs []cliflag.Occurrence, common *clikit.CommonFlags, apply func(cliflag.Occurrence) error) error {
	for _, occ := range occs {
		handled, err := clikit.ApplyCommonOccurrence(occ, common)
		if err != nil {
			return err
		}
		if handled {
			continue
		}
		if apply == nil {
			return UnknownFlagErr(occ)
		}
		if err := apply(occ); err != nil {
			return err
		}
	}
	return nil
}

// LeafParseResult 承载叶命令解析收口后的运行期副本、最终 JSON 输出开关与早退状态。
type LeafParseResult struct {
	RT       *clikit.Runtime
	JSONOut  bool
	ExitCode int
	Handled  bool
}

// FinishLeafParse 统一收口叶命令解析结果（ADR-022 R-N6/R-N7）：
//   - parseErr != nil 时通过 rt.EffectiveJSONForSpec(spec, args) 按三态 JSON 覆盖输出用法错误；
//   - 正常路径经 rt.WithCommon(common) 绑定局部语言与 JSON 覆盖，优先处理帮助短路，
//     并返回经 EffectiveJSONFromCommon 计算后的最终 JSONOut 开关。
func FinishLeafParse(
	rt *clikit.Runtime,
	spec cliflag.CommandSpec,
	args []string,
	common clikit.CommonFlags,
	parseErr error,
	helpText func(*i18n.Localizer) string,
) LeafParseResult {
	if parseErr != nil {
		return LeafParseResult{
			RT:       rt,
			ExitCode: rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), parseErr),
			Handled:  true,
		}
	}
	nextRT := rt.WithCommon(common)
	if common.ShowHelp {
		if helpText != nil && nextRT != nil {
			_, _ = io.WriteString(nextRT.Stdout, helpText(nextRT.Loc()))
		}
		return LeafParseResult{RT: nextRT, ExitCode: clikit.ExitOK, Handled: true}
	}
	return LeafParseResult{RT: nextRT, JSONOut: nextRT.EffectiveJSONFromCommon(common)}
}

// ParseOptionalRevision 解析可选 `--expected-revision` CAS 版本号参数。
func ParseOptionalRevision(raw string) (algebraic.Option[engine.Revision], error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.None[engine.Revision](), nil
	}
	rev, err := engine.ParseRevision(trimmed)
	if err != nil {
		return algebraic.None[engine.Revision](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--expected-revision"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(rev), nil
}

// ParseTagsCSV 严格解析逗号分隔的非空资产标签列表并追加至 dst。
func ParseTagsCSV(flagName, raw string, dst *[]inventory.Tag) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldTag)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}

// ParseAliasesCSV 严格解析逗号分隔的非空节点或主机别名列表并追加至 dst。
func ParseAliasesCSV(flagName, raw string, dst *[]inventory.Alias) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		a, err := inventory.ParseAlias(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldAlias)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, a)
	}
	return nil
}

// ParseSecretRefField 解析单个 `<store>/<item>` 机密引用并包装 CLI 用法错误。
func ParseSecretRefField(raw string) (ref secret.Ref, err error) {
	parsed, err := secret.ParseRef(raw)
	if err != nil {
		return ref, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldSecretRef)), i18n.BoundStr("value", raw))
	}
	return parsed, nil
}

// ParseSecretRefList 解析机密引用参数切片。
func ParseSecretRefList(raws []string) ([]secret.Ref, error) {
	out := make([]secret.Ref, 0, len(raws))
	for _, raw := range raws {
		ref, err := ParseSecretRefField(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

// ParseTargetRefOrStore 严格校验 --ref/--new-ref 与 --store 互斥二选一约束，对齐 VaultSagaRequest 不变量。
func ParseTargetRefOrStore(refRaw, storeRaw string) (ref secret.Ref, store string, err error) {
	trimmedRef, trimmedStore := strings.TrimSpace(refRaw), strings.TrimSpace(storeRaw)
	if (trimmedRef == "") == (trimmedStore == "") {
		return ref, "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIExactlyOneFlagRequired, i18n.Str("flag_a", "--ref/--new-ref"), i18n.Str("flag_b", "--store"))
	}
	if trimmedRef != "" {
		parsed, pErr := ParseSecretRefField(trimmedRef)
		if pErr != nil {
			return ref, "", pErr
		}
		return parsed, "", nil
	}
	return ref, trimmedStore, nil
}

// NewVaultSecretPrompt 构造携带规范英文兜底与结构化双语 TitleMessage/BodyMessage 的机密口令提示请求。
func NewVaultSecretPrompt(titleID, bodyID domi18n.MessageID, subject string) (engine.SecretPromptRequest, error) {
	titleMsg := i18n.NewMessage(titleID)
	bodyMsg := i18n.NewMessage(bodyID)
	return engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      subject,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
}
