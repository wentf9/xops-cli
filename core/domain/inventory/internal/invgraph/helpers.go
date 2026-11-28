package invgraph

import (
	"regexp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ManagedVertexSpec 描述构建跨命名空间代理图时的单个托管节点输入投影。
type ManagedVertexSpec struct {
	Valid    bool
	ID       string
	Aliases  []string
	HopHosts []string
	RouteErr error
}

// OpenSSHVertexSpec 描述构建跨命名空间代理图时的单个 OpenSSH 虚拟节点输入投影。
type OpenSSHVertexSpec struct {
	Valid    bool
	Alias    string
	HopHosts []string
	RouteErr error
}

// BuildAndValidateProxyGraph 按严格顺序校验 maxDepth、顶点合法性与唯一性、别名冲突、边解析、Tarjan 环路与跳板深度。
func BuildAndValidateProxyGraph(
	managed []ManagedVertexSpec,
	openSSH []OpenSSHVertexSpec,
	maxDepth int,
	invalidNodeErr error,
	errs GraphErrors,
) (*ProxyGraph, DAGResult, error) {
	if maxDepth <= 0 {
		return nil, DAGResult{}, domi18n.EF(errs.InvalidGraph, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "max_depth"))
	}
	g := NewProxyGraph(len(managed), len(openSSH), errs)
	if err := registerSpecVertices(g, managed, openSSH, invalidNodeErr, errs.InvalidGraph); err != nil {
		return nil, DAGResult{}, err
	}
	if err := populateSpecEdges(g, managed, openSSH); err != nil {
		return nil, DAGResult{}, err
	}
	res, err := g.Validate(maxDepth)
	return g, res, err
}

func registerSpecVertices(g *ProxyGraph, managed []ManagedVertexSpec, openSSH []OpenSSHVertexSpec, invalidNodeErr, invalidGraphErr error) error {
	for i, n := range managed {
		if !n.Valid {
			return domi18n.EF(invalidNodeErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "nodes"), domi18n.Int("index", i))
		}
		if err := g.AddManagedVertex(n.ID); err != nil {
			return err
		}
	}
	for _, n := range managed {
		if err := g.AddManagedAliases(n.ID, n.Aliases); err != nil {
			return err
		}
	}
	for i, on := range openSSH {
		if !on.Valid {
			return domi18n.EF(invalidGraphErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "openssh_nodes"), domi18n.Int("index", i))
		}
		if err := g.AddOpenSSHVertex(on.Alias); err != nil {
			return err
		}
	}
	return nil
}

func populateSpecEdges(g *ProxyGraph, managed []ManagedVertexSpec, openSSH []OpenSSHVertexSpec) error {
	for _, n := range managed {
		if n.RouteErr != nil {
			return n.RouteErr
		}
		if err := g.SetEdges(VertexKey{NS: NSManaged, Name: n.ID}, n.HopHosts); err != nil {
			return err
		}
	}
	for _, on := range openSSH {
		if on.RouteErr != nil {
			return on.RouteErr
		}
		if err := g.SetEdges(VertexKey{NS: NSOpenSSH, Name: on.Alias}, on.HopHosts); err != nil {
			return err
		}
	}
	return nil
}

// ValidateTargetKeyParts 校验命名空间编码与目标名称合法性（托管命名空间追加资产 ID 字符集检查）。
func ValidateTargetKeyParts(ns uint8, nsName, name string, baseErr error) (string, error) {
	t := strings.TrimSpace(name)
	if (ns != NSManaged && ns != NSOpenSSH) || t == "" || len(t) > MaxIDLen || HasSpaceOrForbidden(t) || strings.EqualFold(t, "none") {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target_key"), domi18n.BoundStr("value", nsName+":"+name))
	}
	if ns == NSManaged {
		if err := ValidateAssetIdent(t, true, baseErr); err != nil {
			return "", err
		}
	}
	return t, nil
}

// ParseTargetKeyRaw 解析 "<namespace>:<name>" 规范文本为 (命名空间编码, 名称)。
func ParseTargetKeyRaw(raw string, baseErr error) (uint8, string, error) {
	nsRaw, name, ok := strings.Cut(raw, ":")
	if !ok {
		return NSInvalid, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target_key"), domi18n.BoundStr("value", raw))
	}
	ns, err := ParseEnumByName(nsRaw, NSMinValid, NSMaxValid, NSInvalid, NamespaceName, baseErr)
	if err != nil {
		return NSInvalid, "", err
	}
	t, err := ValidateTargetKeyParts(ns, NamespaceName(ns), name, baseErr)
	if err != nil {
		return NSInvalid, "", err
	}
	return ns, t, nil
}

// SanitizeDescAndSortedTags 校验单行描述并对标签切片执行上限校验、去重与字典序排序。
func SanitizeDescAndSortedTags[T any](
	rawDesc string,
	rawTags []T,
	isZero func(T) bool,
	cmpFn func(T, T) int,
	eqFn func(T, T) bool,
	baseErr error,
) (string, []T, error) {
	desc, err := SanitizeSingleLine(rawDesc, MaxDescriptionBytes)
	if err != nil {
		return "", nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "description"))
	}
	if len(rawTags) == 0 {
		return desc, nil, nil
	}
	if len(rawTags) > MaxTagsOrAliases || slices.ContainsFunc(rawTags, isZero) {
		return "", nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tags"))
	}
	tags := slices.Clone(rawTags)
	slices.SortFunc(tags, cmpFn)
	return desc, slices.CompactFunc(tags, eqFn), nil
}

// CanonicalizeAliases 校验别名切片上限、非零值及与自身 ID 互斥，并按字典序升序去重。
func CanonicalizeAliases[T any](
	raw []T,
	selfID string,
	valid func(T) bool,
	strFn func(T) string,
	cmpFn func(T, T) int,
	eqFn func(T, T) bool,
) ([]T, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxTagsOrAliases || slices.ContainsFunc(raw, func(a T) bool { return !valid(a) || strFn(a) == selfID }) {
		return nil, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "aliases"))
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, cmpFn)
	return slices.CompactFunc(out, eqFn), nil
}

// ValidateImportWarningRaw 校验导入告警的 code、subject 与 message 字段并返回裁剪后的 subject 与 message。
func ValidateImportWarningRaw(code, subject, message string, invalidIDErr, invalidBundleErr error) (string, string, error) {
	if err := ValidateAssetIdent(code, false, invalidIDErr); err != nil {
		return "", "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "warning_code"), domi18n.BoundStr("value", code))
	}
	subj, err := SanitizeSingleLine(strings.TrimSpace(subject), MaxIDLen)
	if err != nil {
		return "", "", domi18n.WrapS(invalidBundleErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "subject"))
	}
	msg, err := SanitizeSingleLine(strings.TrimSpace(message), MaxWarningMsgBytes)
	if err != nil || msg == "" {
		return "", "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "message"))
	}
	return subj, msg, nil
}

// ValidateSourceFormat 校验并规范化 ImportBundle 来源格式标识（小写裁剪）。
func ValidateSourceFormat(raw string, invalidIDErr, invalidBundleErr error) (string, error) {
	fmtName := strings.ToLower(strings.TrimSpace(raw))
	if fmtName == "" || len(fmtName) > MaxFormatNameLen || ValidateAssetIdent(fmtName, false, invalidIDErr) != nil {
		return "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "source_format"), domi18n.BoundStr("value", raw))
	}
	return fmtName, nil
}

// ValidateAndSortNodes 校验节点列表有效性、主机与身份引用完整性，并按比较函数排序返回副本。
func ValidateAndSortNodes[N any, H, I comparable](
	raw []N,
	hosts map[H]bool,
	idents map[I]bool,
	valid func(N) bool,
	hostRef func(N) H,
	identRef func(N) I,
	idStr func(N) string,
	cmpFn func(N, N) int,
	invalidNodeErr, missingRefErr error,
) ([]N, error) {
	for i, n := range raw {
		if !valid(n) {
			return nil, domi18n.EF(invalidNodeErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "nodes"), domi18n.Int("index", i))
		}
		if !hosts[hostRef(n)] || !idents[identRef(n)] {
			return nil, domi18n.EF(missingRefErr, domi18n.KeyInvNodeMissingAssetRef, domi18n.BoundStr("node", idStr(n)))
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, cmpFn)
	return out, nil
}

// ValidateUniqueRuleNames 校验质询规则列表中每个条目有效且非空规则名不重复。
func ValidateUniqueRuleNames[T any](items []T, valid func(T) bool, nameOf func(T) string, invalidAuthErr, invalidRuleErr error) error {
	seen := make(map[string]bool, len(items))
	for i, r := range items {
		if !valid(r) {
			return domi18n.EF(invalidAuthErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "rules"), domi18n.Int("index", i))
		}
		if name := nameOf(r); name != "" {
			if seen[name] {
				return domi18n.EF(invalidRuleErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "challenge_rule"), domi18n.BoundStr("value", name))
			}
			seen[name] = true
		}
	}
	return nil
}

// MapSlice 将无错映射函数应用到非空切片；空切片返回 nil 保持序列化一致。
func MapSlice[A, B any](in []A, fn func(A) B) []B {
	if len(in) == 0 {
		return nil
	}
	out := make([]B, len(in))
	for i, item := range in {
		out[i] = fn(item)
	}
	return out
}

// IndexUniqueWithAliases 在 IndexUnique 基础上同步校验实体全部别名不与任何主键或其他别名碰撞，
// 并返回覆盖主键与全部别名的 O(1) 确定性查找索引（映射至排序后切片下标）。
func IndexUniqueWithAliases[T any, K comparable](
	raw []T,
	valid func(T) bool,
	keyOf func(T) K,
	strOf func(K) string,
	cmpKey func(K, K) int,
	aliasesOf func(T) []string,
	aliasKind string,
	badErr, dupErr error,
) ([]T, map[K]bool, map[string]int, error) {
	items, keySet, err := IndexUnique(raw, valid, keyOf, cmpKey, badErr, dupErr)
	if err != nil {
		return nil, nil, nil, err
	}
	lookup := make(map[string]int, len(items))
	for i, item := range items {
		lookup[strOf(keyOf(item))] = i
	}
	for i, item := range items {
		if err := registerUniqueAliases(lookup, i, aliasesOf(item), aliasKind, dupErr); err != nil {
			return nil, nil, nil, err
		}
	}
	return items, keySet, lookup, nil
}

func registerUniqueAliases(lookup map[string]int, idx int, aliases []string, aliasKind string, dupErr error) error {
	for _, a := range aliases {
		if _, taken := lookup[a]; taken {
			return domi18n.EF(dupErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", aliasKind), domi18n.BoundStr("value", a))
		}
		lookup[a] = idx
	}
	return nil
}

// CloneAndSortValid 校验切片全部元素有效后克隆并按比较函数确定性排序。
func CloneAndSortValid[T any](raw []T, valid func(T) bool, cmpFn func(T, T) int, field string, baseErr error) ([]T, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := slices.Clone(raw)
	if slices.ContainsFunc(out, func(x T) bool { return !valid(x) }) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
	}
	slices.SortFunc(out, cmpFn)
	return out, nil
}

// CompileRuleMeta 校验质询规则名称并编译 prompt/instruction 有界正则表达式。
func CompileRuleMeta(rawName, promptPat, instrPat string, requireName bool, invalidIDErr, baseErr error) (string, *regexp.Regexp, *regexp.Regexp, error) {
	name := strings.TrimSpace(rawName)
	if (requireName && name == "") || (name != "" && ValidateAssetIdent(name, false, invalidIDErr) != nil) {
		return "", nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "name"), domi18n.BoundStr("value", rawName))
	}
	pr, err := CompileBoundedRegex(promptPat, true, baseErr)
	if err != nil {
		return "", nil, nil, err
	}
	ir, err := CompileBoundedRegex(instrPat, false, baseErr)
	if err != nil {
		return "", nil, nil, err
	}
	return name, pr, ir, nil
}

// ValidateKnownStores 校验所有被引用的凭据存储名称均登记在 knownStores 中。
func ValidateKnownStores(knownStores, usedStores []string, unknownErr error) error {
	for _, store := range usedStores {
		if !slices.Contains(knownStores, store) {
			return domi18n.EF(unknownErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "secret_store"), domi18n.BoundStr("value", store))
		}
	}
	return nil
}
