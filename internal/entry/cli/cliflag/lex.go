package cliflag

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// SplitLongFlag 将 `--name` 或 `--name=value` 拆分为 (name, value, hasInlineValue)。
func SplitLongFlag(raw string) (name, val string, hasEq bool) {
	body := strings.TrimPrefix(raw, "--")
	if k, v, ok := strings.Cut(body, "="); ok {
		return k, v, true
	}
	return body, "", false
}

// ParseLongFlagName 严格校验 raw 以 `--` 开头且名称非空后拆分 (name, val, hasEq, isLong)；
// 拒绝裸位置词、单横线短选项、`"--"` 与 `"--=..."`。
func ParseLongFlagName(raw string) (name, val string, hasEq, isLong bool) {
	if !strings.HasPrefix(raw, "--") || len(raw) <= 2 {
		return "", "", false, false
	}
	name, val, hasEq = SplitLongFlag(raw)
	if name == "" {
		return "", "", false, false
	}
	return name, val, hasEq, true
}

// ParseBoolLiteral 以统一 ADR-022 文法解析长选项布尔字面量：
// 大小写不敏感、忽略首尾空白，仅接受 true/1/yes 与 false/0/no（拒绝 t/f 等歧义简写）。
func ParseBoolLiteral(raw string) (val, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes":
		return true, true
	case "false", "0", "no":
		return false, true
	default:
		return false, false
	}
}

// ParseOptionalBool 解析可选赋值长布尔标志（无 `=` 默认 true；有 `=` 严格执行 ParseBoolLiteral）。
func ParseOptionalBool(name, inlineVal string, hasEq bool) (bool, error) {
	if !hasEq {
		return true, nil
	}
	if v, ok := ParseBoolLiteral(inlineVal); ok {
		return v, nil
	}
	return false, i18n.EF(ErrUsage, i18n.KeyCLIInvalidBoolFlag, i18n.BoundStr("flag", name), i18n.BoundStr("value", inlineVal))
}

func parseBoolOrCountFlag(def FlagDef, name, inlineVal string, hasEq bool) (bool, error) {
	if def.NoValueEq && hasEq {
		return false, i18n.EF(ErrUsage, i18n.KeyCLIInvalidBoolFlag, i18n.BoundStr("flag", name), i18n.BoundStr("value", inlineVal))
	}
	return ParseOptionalBool(name, inlineVal, hasEq)
}

func consumeLongValueToken(args []string, idx int, inlineVal string, hasEq bool, flagName string) (val string, advance int, err error) {
	if hasEq {
		return inlineVal, 0, nil
	}
	if idx+1 >= len(args) {
		return "", 0, i18n.EF(ErrUsage, i18n.KeyCLIMissingLongValue, i18n.BoundStr("flag", flagName))
	}
	return args[idx+1], 1, nil
}

// consumeShortValueToken 按 OpenSSH 习惯读取短选项值：有紧贴余串时原样返回（不剥离 '='），否则消费下一参数 token。
func consumeShortValueToken(args []string, idx int, ch byte, rest string) (val string, advance int, err error) {
	if rest != "" {
		return rest, 0, nil
	}
	if idx+1 >= len(args) {
		return "", 0, i18n.EF(ErrUsage, i18n.KeyCLIMissingShortValue, i18n.BoundStr("flag", string(ch)))
	}
	return args[idx+1], 1, nil
}

func isPositionalToken(tok string) bool {
	return !strings.HasPrefix(tok, "-") || tok == "-"
}

func decodeFirstRune(s string) string {
	if s == "" {
		return ""
	}
	r, _ := utf8.DecodeRuneInString(s)
	return string(r)
}

func cloneStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	return slices.Clone(src)
}

type flagIndex struct {
	ids    map[string]FlagDef
	longs  map[string]FlagDef
	shorts map[byte]FlagDef
}

func newFlagIndex() *flagIndex {
	return &flagIndex{
		ids:    make(map[string]FlagDef),
		longs:  make(map[string]FlagDef),
		shorts: make(map[byte]FlagDef),
	}
}

func buildFlagIndex(spec CommandSpec) *flagIndex {
	idx := newFlagIndex()
	addFlagsToIndex(idx, EffectiveFlags(spec))
	return idx
}

func mergeFlagIndex(base *flagIndex, child CommandSpec) *flagIndex {
	merged := cloneFlagIndex(base)
	addFlagsToIndex(merged, EffectiveFlags(child))
	return merged
}

func cloneFlagIndex(src *flagIndex) *flagIndex {
	dst := newFlagIndex()
	if src == nil {
		return dst
	}
	maps.Copy(dst.ids, src.ids)
	maps.Copy(dst.longs, src.longs)
	maps.Copy(dst.shorts, src.shorts)
	return dst
}

func addFlagsToIndex(idx *flagIndex, flags []FlagDef) {
	for _, def := range flags {
		idx.ids[def.ID] = def
		if def.Long != "" {
			idx.longs[def.Long] = def
		}
		for _, alias := range def.Aliases {
			if alias != "" {
				idx.longs[alias] = def
			}
		}
		for _, ch := range def.Shorts {
			// 纵深防线：即使调用方跳过 ValidateSpec，保留短标 'h' 亦永不进入运行期查找表。
			if ch != 'h' {
				idx.shorts[ch] = def
			}
		}
	}
}

func validateCommandWord(s string) bool {
	return validateIdent(s) && !strings.HasPrefix(s, "-")
}

func validateIdent(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, " \t\r\n")
}

func validateLongName(s string) bool {
	return validateIdent(s) && !strings.HasPrefix(s, "-") && !strings.ContainsRune(s, '=')
}

func validateShortByte(ch byte) bool {
	return ch >= 0x21 && ch <= 0x7e && ch != '-' && ch != '=' && ch != 'h'
}

func validateAndInsertFlag(idx *flagIndex, def FlagDef) error {
	if err := validateFlagBasics(idx, def); err != nil {
		return err
	}
	if err := validateAndInsertLongs(idx, def); err != nil {
		return err
	}
	return validateAndInsertShorts(idx, def)
}

func invalidStopPolicyErr(p StopPolicy) error {
	return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "stop_policy"), domi18n.BoundStr("value", p.String()))
}

// isCanonicalHelpFlag 校验保留长名/ID `"help"` 是否严格匹配唯一规范声明（R-M11），
// 彻底封堵自定义 FlagValue `"help"` 造成 Parse 与 PreScan 语义分叉。
func isCanonicalHelpFlag(def FlagDef) bool {
	return def.ID == "help" &&
		def.Long == "help" &&
		len(def.Aliases) == 0 &&
		len(def.Shorts) == 0 &&
		def.Kind == FlagBool &&
		def.NoValueEq &&
		def.Role == FlagRoleNone
}

func validateFlagBasics(idx *flagIndex, def FlagDef) error {
	if !validateIdent(def.ID) {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_id"), domi18n.BoundStr("value", def.ID))
	}
	if def.ID == "help" && !isCanonicalHelpFlag(def) {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_id"), domi18n.BoundStr("value", def.ID))
	}
	if _, dup := idx.ids[def.ID]; dup {
		return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "flag_id"), domi18n.BoundStr("value", def.ID))
	}
	if !def.Kind.IsValid() {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_kind"), domi18n.BoundStr("value", def.Kind.String()))
	}
	if !def.Role.IsValid() {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_role"), domi18n.BoundStr("value", def.Role.String()))
	}
	if def.NoValueEq && def.Kind == FlagValue {
		return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "flag_no_value_eq"))
	}
	if def.Long == "" && len(def.Shorts) == 0 {
		return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "flag_trigger"))
	}
	if def.Long == "" && len(def.Aliases) > 0 {
		return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "flag_aliases"))
	}
	idx.ids[def.ID] = def
	return nil
}

func validateAndInsertLongs(idx *flagIndex, def FlagDef) error {
	if def.Long != "" {
		if err := insertLongName(idx, def.Long, def); err != nil {
			return err
		}
	}
	for _, alias := range def.Aliases {
		if err := insertLongName(idx, alias, def); err != nil {
			return err
		}
	}
	return nil
}

func insertLongName(idx *flagIndex, name string, def FlagDef) error {
	if !validateLongName(name) || (name == "help" && !isCanonicalHelpFlag(def)) {
		return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_long"), domi18n.BoundStr("value", name))
	}
	if _, dup := idx.longs[name]; dup {
		return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "flag_long"), domi18n.BoundStr("value", name))
	}
	idx.longs[name] = def
	return nil
}

func validateAndInsertShorts(idx *flagIndex, def FlagDef) error {
	for _, ch := range def.Shorts {
		if !validateShortByte(ch) {
			return domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_short"), domi18n.BoundStr("value", string(ch)))
		}
		if _, dup := idx.shorts[ch]; dup {
			return domi18n.E(domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "flag_short"), domi18n.BoundStr("value", string(ch)))
		}
		idx.shorts[ch] = def
	}
	return nil
}

// skipShortClusterPre 严格执行 ADR-022 R-M2 短选项簇 4 步表：
// 1. 已知带值短标（紧贴余串返回 0，簇尾跳下参返回 1）；2. 'h' 止簇返回 0；
// 3. 已知布尔/计数短标继续；4. 未知或非法短标立即止簇返回 0（杜绝 -zp --json / -vzl --lang=zh 误吞）。
func skipShortClusterPre(args []string, idx int, cluster string, index *flagIndex, onFlag func(FlagDef)) int {
	for i := range len(cluster) {
		ch := cluster[i]
		def, ok := index.shorts[ch]
		if !ok || ch == 'h' || !def.Kind.IsValid() {
			return 0
		}
		if onFlag != nil {
			onFlag(def)
		}
		if def.Kind == FlagValue {
			if i+1 < len(cluster) || idx+1 >= len(args) {
				return 0
			}
			return 1
		}
	}
	return 0
}
