// Package assetfmt 为 cmdasset 提供无环、无状态的 CLI 参数解析、领域值构造与结果格式化辅助。
//
// 核心架构边界（LayerEntry）：
//   - 仅依赖标准库、core/domain/**、core/engine、internal/entry/cli/clikit 与 internal/i18n；
//   - 严禁导入 internal/host/**、core/osfs、core/ports 或回指 cmdasset；
//   - 全包零 init()、零可变包级 var、零裸 go、零 os.Exit、零 //nolint:。
package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RequireInventoryClient 将 SessionRunner 断言为资产目录客户端能力，缺失时失败关闭。
func RequireInventoryClient(runner clikit.SessionRunner) (clikit.InventoryClient, error) {
	c, ok := runner.(clikit.InventoryClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "InventoryClient"))
	}
	return c, nil
}

// RequireVaultClient 将 SessionRunner 断言为凭据库客户端能力，缺失时失败关闭。
func RequireVaultClient(runner clikit.SessionRunner) (clikit.VaultClient, error) {
	c, ok := runner.(clikit.VaultClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "VaultClient"))
	}
	return c, nil
}

// ParseLongFlags 统一驱动含公共长参数与 `-h` 的无状态标志扫描循环，遇到帮助标记立即短路，
// 并将剩余令牌委托给 handle 处理。
func ParseLongFlags(args []string, common *clikit.CommonFlags, handle func(cur *clikit.FlagCursor, tok string) error) error {
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() && !common.ShowHelp {
		if err := stepLongFlag(cur, common, handle); err != nil {
			return err
		}
	}
	return nil
}

func stepLongFlag(cur *clikit.FlagCursor, common *clikit.CommonFlags, handle func(cur *clikit.FlagCursor, tok string) error) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	if tok == "-h" {
		common.ShowHelp = true
		return nil
	}
	return handle(cur, tok)
}

// ParseCommonOnly 仅接受公共长参数与 `-h`，拒绝任何位置参数或未知标志。
func ParseCommonOnly(args []string) (clikit.CommonFlags, error) {
	var common clikit.CommonFlags
	err := ParseLongFlags(args, &common, func(_ *clikit.FlagCursor, tok string) error {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	})
	return common, err
}

// ParsePositionalArgs 解析公共长参数、`-h` 与普通位置参数，拒绝未识别的 `-` 前缀标志。
func ParsePositionalArgs(args []string) (clikit.CommonFlags, []string, error) {
	var common clikit.CommonFlags
	var pos []string
	err := ParseLongFlags(args, &common, func(_ *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		pos = append(pos, tok)
		return nil
	})
	if err != nil {
		return common, nil, err
	}
	return common, pos, nil
}

// ParseValueLongFlags 解析仅含公共长参数与键值长标志的参数序列，逐项经 apply 分发。
func ParseValueLongFlags(args []string, common *clikit.CommonFlags, apply func(name, val, rawTok string) error) error {
	return ParseLongFlags(args, common, func(cur *clikit.FlagCursor, tok string) error {
		return ConsumeValueLongFlag(cur, tok, apply)
	})
}

// ConsumeValueLongFlag 校验单个令牌为规范长标志并消费其值，随后交由 apply 落入目标结构体。
func ConsumeValueLongFlag(cur *clikit.FlagCursor, tok string, apply func(name, val, rawTok string) error) error {
	name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
	if !isLong {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return apply(name, val, tok)
}

// ParseLongFlagsWithBool 解析含公共长参数、单个可选布尔长标志及若干键值长标志的参数序列。
func ParseLongFlagsWithBool(
	args []string,
	common *clikit.CommonFlags,
	boolFlag string,
	boolDst *bool,
	apply func(name, val, rawTok string) error,
) error {
	return ParseLongFlags(args, common, func(cur *clikit.FlagCursor, tok string) error {
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if !isLong {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		if name == boolFlag {
			v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			*boolDst = v
			return err
		}
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return err
		}
		return apply(name, val, tok)
	})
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

// ParseTagsCSV 解析逗号分隔的资产标签列表并追加至 dst。
func ParseTagsCSV(raw string, dst *[]inventory.Tag) error {
	for _, item := range clikit.SplitCSV(raw) {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldTag)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}

// ParseAliasesCSV 解析逗号分隔的节点别名列表并追加至 dst。
func ParseAliasesCSV(raw string, dst *[]inventory.Alias) error {
	for _, item := range clikit.SplitCSV(raw) {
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

// ParseSecretRefList 解析非空机密引用参数切片。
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

// FilterNodesByTag 按精确标签名过滤节点切片；filterTag 为空时原样返回。
func FilterNodesByTag(nodes []inventory.Node, filterTag string) []inventory.Node {
	if filterTag == "" {
		return nodes
	}
	var out []inventory.Node
	for _, n := range nodes {
		for _, t := range n.Tags() {
			if t.String() == filterTag {
				out = append(out, n)
				break
			}
		}
	}
	return out
}
