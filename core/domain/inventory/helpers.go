package inventory

import (
	"regexp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type managedVertexSpec struct {
	valid    bool
	id       string
	aliases  []string
	hopHosts []string
	routeErr error
}

type profileVertexSpec struct {
	valid    bool
	id       string
	hopHosts []string
	routeErr error
}

func buildAndValidateProxyGraphRaw(
	managed []managedVertexSpec,
	profiles []profileVertexSpec,
	maxDepth int,
	invalidNodeErr, invalidProfileErr error,
	errs graphErrors,
) (*proxyGraph, dagResult, error) {
	if maxDepth <= 0 {
		return nil, dagResult{}, domi18n.EF(errs.invalidGraph, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "max_depth"))
	}
	g := newProxyGraph(len(managed), len(profiles), errs)
	if err := registerSpecVertices(g, managed, profiles, invalidNodeErr, invalidProfileErr); err != nil {
		return nil, dagResult{}, err
	}
	if err := populateSpecEdges(g, managed, profiles); err != nil {
		return nil, dagResult{}, err
	}
	res, err := g.validate(maxDepth)
	return g, res, err
}

func registerSpecVertices(g *proxyGraph, managed []managedVertexSpec, profiles []profileVertexSpec, invalidNodeErr, invalidProfileErr error) error {
	for i, n := range managed {
		if !n.valid {
			return domi18n.EF(invalidNodeErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "nodes"), domi18n.Int("index", i))
		}
		if err := g.addManagedVertex(n.id); err != nil {
			return err
		}
	}
	for _, n := range managed {
		if err := g.addManagedAliases(n.id, n.aliases); err != nil {
			return err
		}
	}
	for i, p := range profiles {
		if !p.valid {
			return domi18n.EF(invalidProfileErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "profiles"), domi18n.Int("index", i))
		}
		if err := g.addProfileVertex(p.id); err != nil {
			return err
		}
	}
	return nil
}

func populateSpecEdges(g *proxyGraph, managed []managedVertexSpec, profiles []profileVertexSpec) error {
	for _, n := range managed {
		if n.routeErr != nil {
			return n.routeErr
		}
		if err := g.setEdges(vertexKey{ns: nsManaged, name: n.id}, n.hopHosts); err != nil {
			return err
		}
	}
	for _, p := range profiles {
		if p.routeErr != nil {
			return p.routeErr
		}
		if err := g.setEdges(vertexKey{ns: nsProfile, name: p.id}, p.hopHosts); err != nil {
			return err
		}
	}
	return nil
}

func validateTargetKeyParts(ns uint8, nsName, name string, baseErr error) (string, error) {
	t := strings.TrimSpace(name)
	if ns != nsManaged || t == "" || len(t) > maxIDLen || hasSpaceOrForbidden(t) || strings.EqualFold(t, "none") {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target_key"), domi18n.BoundStr("value", nsName+":"+name))
	}
	if err := validateAssetIdent(t, true, baseErr); err != nil {
		return "", err
	}
	return t, nil
}

func parseTargetKeyRaw(raw string, baseErr error) (uint8, string, error) {
	nsRaw, name, ok := strings.Cut(raw, ":")
	if !ok {
		return nsInvalid, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target_key"), domi18n.BoundStr("value", raw))
	}
	ns, err := parseEnumByName(nsRaw, nsMinValid, nsMaxValid, nsInvalid, namespaceName, baseErr)
	if err != nil {
		return nsInvalid, "", err
	}
	t, err := validateTargetKeyParts(ns, namespaceName(ns), name, baseErr)
	if err != nil {
		return nsInvalid, "", err
	}
	return ns, t, nil
}

func sanitizeDescAndSortedTags[T any](
	rawDesc string,
	rawTags []T,
	isZero func(T) bool,
	cmpFn func(T, T) int,
	eqFn func(T, T) bool,
	baseErr error,
) (string, []T, error) {
	desc, err := sanitizeSingleLine(rawDesc, maxDescriptionBytes)
	if err != nil {
		return "", nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "description"))
	}
	if len(rawTags) == 0 {
		return desc, nil, nil
	}
	if len(rawTags) > maxTagsOrAliases || slices.ContainsFunc(rawTags, isZero) {
		return "", nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tags"))
	}
	tags := slices.Clone(rawTags)
	slices.SortFunc(tags, cmpFn)
	return desc, slices.CompactFunc(tags, eqFn), nil
}

func canonicalizeAliasesGeneric[T any](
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
	if len(raw) > maxTagsOrAliases || slices.ContainsFunc(raw, func(a T) bool { return !valid(a) || strFn(a) == selfID }) {
		return nil, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "aliases"))
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, cmpFn)
	return slices.CompactFunc(out, eqFn), nil
}

func validateImportWarningRaw(code, subject, message string, invalidIDErr, invalidBundleErr error) (string, string, error) {
	if err := validateAssetIdent(code, false, invalidIDErr); err != nil {
		return "", "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "warning_code"), domi18n.BoundStr("value", code))
	}
	subj, err := sanitizeSingleLine(strings.TrimSpace(subject), maxIDLen)
	if err != nil {
		return "", "", domi18n.WrapS(invalidBundleErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "subject"))
	}
	msg, err := sanitizeSingleLine(strings.TrimSpace(message), maxWarningMsgBytes)
	if err != nil || msg == "" {
		return "", "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "message"))
	}
	return subj, msg, nil
}

func validateSourceFormat(raw string, invalidIDErr, invalidBundleErr error) (string, error) {
	fmtName := strings.ToLower(strings.TrimSpace(raw))
	if fmtName == "" || len(fmtName) > maxFormatNameLen || validateAssetIdent(fmtName, false, invalidIDErr) != nil {
		return "", domi18n.EF(invalidBundleErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "source_format"), domi18n.BoundStr("value", raw))
	}
	return fmtName, nil
}

func validateUniqueRuleNames[T any](items []T, valid func(T) bool, nameOf func(T) string, invalidAuthErr, invalidRuleErr error) error {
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

func mapSlice[A, B any](in []A, fn func(A) B) []B {
	if len(in) == 0 {
		return nil
	}
	out := make([]B, len(in))
	for i, item := range in {
		out[i] = fn(item)
	}
	return out
}

func indexUniqueWithAliases[T any, K comparable](
	raw []T,
	valid func(T) bool,
	keyOf func(T) K,
	strOf func(K) string,
	cmpKey func(K, K) int,
	aliasesOf func(T) []string,
	aliasKind string,
	badErr, dupErr error,
) ([]T, map[K]bool, map[string]int, error) {
	items, keySet, err := indexUniqueWithDup(raw, valid, keyOf, cmpKey, badErr, dupErr)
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

func cloneAndSortValid[T any](raw []T, valid func(T) bool, cmpFn func(T, T) int, field string, baseErr error) ([]T, error) {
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

func compileRuleMetaRaw(rawName, promptPat, instrPat string, requireName bool, invalidIDErr, baseErr error) (string, *regexp.Regexp, *regexp.Regexp, error) {
	name := strings.TrimSpace(rawName)
	if (requireName && name == "") || (name != "" && validateAssetIdent(name, false, invalidIDErr) != nil) {
		return "", nil, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "name"), domi18n.BoundStr("value", rawName))
	}
	pr, err := compileBoundedRegex(promptPat, true, baseErr)
	if err != nil {
		return "", nil, nil, err
	}
	ir, err := compileBoundedRegex(instrPat, false, baseErr)
	if err != nil {
		return "", nil, nil, err
	}
	return name, pr, ir, nil
}

func validateKnownStores(knownStores, usedStores []string, unknownErr error) error {
	for _, store := range usedStores {
		if !slices.Contains(knownStores, store) {
			return domi18n.EF(unknownErr, domi18n.KeyCommonUnknownValue, domi18n.Str("kind", "secret_store"), domi18n.BoundStr("value", store))
		}
	}
	return nil
}
