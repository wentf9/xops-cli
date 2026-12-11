package i18n

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n/internal/compiledcatalog"
	"go.yaml.in/yaml/v3"
)

const (
	yamlStringTag        = "!!str"
	localeDirPrefix      = "locales"
	catalogFileExtension = ".yaml"
)

var _ yaml.Unmarshaler = (*Entry)(nil)

func (e *Entry) UnmarshalYAML(value *yaml.Node) error {
	if e == nil {
		return fmt.Errorf("%w: %w", ErrCatalogCorrupt, domi18n.ErrNilReceiver)
	}
	*e = Entry{}
	if value == nil {
		return fmt.Errorf("%w: catalog entry must be a non-empty string or plural mapping", ErrCatalogCorrupt)
	}
	switch value.Kind {
	case yaml.ScalarNode:
		return e.unmarshalScalar(value)
	case yaml.MappingNode:
		return e.unmarshalPluralMapping(value)
	default:
		return fmt.Errorf("%w: catalog entry must be a non-empty string or plural mapping", ErrCatalogCorrupt)
	}
}

func (e *Entry) unmarshalScalar(value *yaml.Node) error {
	if value.ShortTag() != yamlStringTag {
		return fmt.Errorf("%w: catalog entry must be a non-empty string or plural mapping", ErrCatalogCorrupt)
	}
	if strings.TrimSpace(value.Value) == "" {
		return fmt.Errorf("%w: catalog entry template must not be empty", ErrCatalogCorrupt)
	}
	if _, err := domi18n.ExtractPlaceholders(value.Value); err != nil {
		return fmt.Errorf("%w: catalog entry has invalid template: %w", ErrCatalogCorrupt, err)
	}
	e.Other = value.Value
	return nil
}

func (e *Entry) unmarshalPluralMapping(value *yaml.Node) error {
	if len(value.Content) == 0 || len(value.Content)%2 != 0 {
		return fmt.Errorf("%w: catalog entry must be a non-empty string or plural mapping", ErrCatalogCorrupt)
	}
	var parsed Entry
	var seenOne, seenOther bool
	for i := 0; i < len(value.Content); i += 2 {
		if err := applyPluralField(value.Content[i], value.Content[i+1], &parsed, &seenOne, &seenOther); err != nil {
			return err
		}
	}
	if !seenOther {
		return fmt.Errorf("%w: plural entry missing required other field", ErrCatalogCorrupt)
	}
	if err := validateEntryPlaceholders(parsed, seenOne); err != nil {
		return err
	}
	*e = parsed
	return nil
}

func applyPluralField(kNode, vNode *yaml.Node, dst *Entry, seenOne, seenOther *bool) error {
	if kNode == nil || kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != yamlStringTag {
		return fmt.Errorf("%w: catalog entry must be a non-empty string or plural mapping", ErrCatalogCorrupt)
	}
	field := kNode.Value
	switch field {
	case "one":
		return assignPluralValue("one", vNode, &dst.One, seenOne)
	case "other":
		return assignPluralValue("other", vNode, &dst.Other, seenOther)
	default:
		return fmt.Errorf("%w: unknown field %s in entry", ErrCatalogCorrupt, domi18n.BoundDisplayText(field, domi18n.MaxParamKeyBytes))
	}
}

func assignPluralValue(field string, vNode *yaml.Node, target *string, seen *bool) error {
	if *seen {
		return fmt.Errorf("%w: duplicate field %s in entry", ErrCatalogCorrupt, field)
	}
	if vNode == nil || vNode.Kind != yaml.ScalarNode || vNode.ShortTag() != yamlStringTag || strings.TrimSpace(vNode.Value) == "" {
		return fmt.Errorf("%w: entry field %s must be a non-empty string", ErrCatalogCorrupt, field)
	}
	*seen = true
	*target = vNode.Value
	return nil
}

func LoadCatalogFromFS(fsys fs.FS) (*Catalog, error) {
	if fsys == nil {
		return nil, fmt.Errorf("%w: catalog filesystem must not be nil", ErrCatalogCorrupt)
	}
	locales := []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh}
	tables := make(map[domi18n.Locale]map[string]Entry, len(locales))
	for _, loc := range locales {
		table, err := loadLocaleDir(fsys, loc)
		if err != nil {
			return nil, err
		}
		tables[loc] = table
	}
	if err := validateLocaleSymmetry(tables[domi18n.LocaleEn], tables[domi18n.LocaleZh]); err != nil {
		return nil, err
	}
	return &Catalog{entries: tables, valid: true}, nil
}

func loadLocaleDir(fsys fs.FS, loc domi18n.Locale) (map[string]Entry, error) {
	dir := path.Join(localeDirPrefix, loc.String())
	dirEntries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("%w: missing locale catalog %s: %w", ErrCatalogCorrupt, loc.String(), err)
	}
	var yamlFiles []string
	for _, de := range dirEntries {
		if !de.IsDir() && path.Ext(de.Name()) == catalogFileExtension {
			yamlFiles = append(yamlFiles, de.Name())
		}
	}
	if len(yamlFiles) == 0 {
		return nil, fmt.Errorf("%w: missing locale catalog %s", ErrCatalogCorrupt, loc.String())
	}
	slices.Sort(yamlFiles)
	table := make(map[string]Entry)
	for _, name := range yamlFiles {
		filePath := path.Join(dir, name)
		data, readErr := fs.ReadFile(fsys, filePath)
		if readErr != nil {
			return nil, fmt.Errorf("%w: failed to load catalog file %s: %w", ErrCatalogCorrupt, boundCatalogPath(filePath), readErr)
		}
		if parseErr := parseCatalogFile(loc, filePath, data, table); parseErr != nil {
			return nil, parseErr
		}
	}
	if len(table) == 0 {
		return nil, fmt.Errorf("%w: missing locale catalog %s", ErrCatalogCorrupt, loc.String())
	}
	return table, nil
}

func parseCatalogFile(loc domi18n.Locale, filePath string, data []byte, dst map[string]Entry) error {
	root, err := decodeSingleMappingRoot(filePath, data)
	if err != nil {
		return err
	}
	for i := 0; i < len(root.Content); i += 2 {
		if err := parseCatalogPair(loc, filePath, root.Content[i], root.Content[i+1], dst); err != nil {
			return err
		}
	}
	return nil
}

func decodeSingleMappingRoot(filePath string, data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: invalid YAML catalog in %s: %w", ErrCatalogCorrupt, boundCatalogPath(filePath), err)
	}
	var trailing yaml.Node
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: invalid YAML catalog in %s", ErrCatalogCorrupt, boundCatalogPath(filePath))
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, fmt.Errorf("%w: invalid YAML catalog in %s", ErrCatalogCorrupt, boundCatalogPath(filePath))
	}
	root := doc.Content[0]
	if root == nil || root.Kind != yaml.MappingNode || len(root.Content)%2 != 0 {
		return nil, fmt.Errorf("%w: invalid YAML catalog in %s", ErrCatalogCorrupt, boundCatalogPath(filePath))
	}
	return root, nil
}

func parseCatalogPair(loc domi18n.Locale, filePath string, kNode, vNode *yaml.Node, dst map[string]Entry) error {
	if kNode == nil || kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != yamlStringTag {
		return fmt.Errorf("%w: invalid YAML catalog in %s", ErrCatalogCorrupt, boundCatalogPath(filePath))
	}
	rawKey := kNode.Value
	if !isValidCatalogKey(rawKey) {
		return fmt.Errorf("%w: invalid message key %s in %s", ErrCatalogCorrupt, domi18n.BoundDisplayText(rawKey, maxCatalogKeyBytes), boundCatalogPath(filePath))
	}
	if _, exists := dst[rawKey]; exists {
		return fmt.Errorf("%w: duplicate message key %s in locale %s", ErrCatalogCorrupt, rawKey, loc.String())
	}
	var entry Entry
	if err := entry.UnmarshalYAML(vNode); err != nil {
		if errors.Is(err, domi18n.ErrInvalidTemplate) {
			return fmt.Errorf("%w: invalid template syntax for key %s: %w", ErrCatalogCorrupt, rawKey, err)
		}
		return fmt.Errorf("%w: invalid catalog entry for key %s: %w", ErrCatalogCorrupt, rawKey, err)
	}
	dst[rawKey] = entry
	return nil
}

func boundCatalogPath(filePath string) string {
	return domi18n.BoundDisplayText(filePath, domi18n.MaxParamStringBytes)
}

func TestDiskYAMLZeroDriftAgainstCompiledCatalog(t *testing.T) {
	diskCat, err := LoadCatalogFromFS(os.DirFS("."))
	if err != nil {
		t.Fatalf("LoadCatalogFromFS(os.DirFS(\".\")) 失败: %v", err)
	}
	builtinCat, err := LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog() 失败: %v", err)
	}

	diskEn := diskCat.entries[domi18n.LocaleEn]
	diskZh := diskCat.entries[domi18n.LocaleZh]
	allCompiled := compiledcatalog.AllKeys()
	if !slices.IsSorted(allCompiled) || len(allCompiled) != len(diskEn) {
		t.Fatalf("compiledcatalog.AllKeys() len=%d sorted=%v, want len=%d", len(allCompiled), slices.IsSorted(allCompiled), len(diskEn))
	}

	assertCompiledLookupParity(t, builtinCat, diskEn, diskZh)
	assertCompiledFallbackParity(t, diskEn)
}

func assertCompiledLookupParity(t *testing.T, builtinCat *Catalog, diskEn, diskZh map[string]Entry) {
	t.Helper()
	for _, key := range sortedMapKeys(diskEn) {
		id := domi18n.MessageID(key)
		if gotEn, okEn := builtinCat.lookupEntry(domi18n.LocaleEn, id); !okEn || gotEn != diskEn[key] {
			t.Errorf("en 词条漂移 %q: compiled=(%+v,%v) yaml=%+v", key, gotEn, okEn, diskEn[key])
		}
		if gotZh, okZh := builtinCat.lookupEntry(domi18n.LocaleZh, id); !okZh || gotZh != diskZh[key] {
			t.Errorf("zh 词条漂移 %q: compiled=(%+v,%v) yaml=%+v", key, gotZh, okZh, diskZh[key])
		}
	}
}

func assertCompiledFallbackParity(t *testing.T, diskEn map[string]Entry) {
	t.Helper()
	for _, id := range domi18n.CoreKeys() {
		key := string(id)
		if got := domi18n.CanonicalFallback(id); got != diskEn[key].Other {
			t.Errorf("corecatalog 漂移 %q: got=%q want=%q", key, got, diskEn[key].Other)
		}
		if gotOne := compiledcatalog.LookupCoreEnOne(key); gotOne != diskEn[key].One {
			t.Errorf("LookupCoreEnOne 漂移 %q: got=%q want=%q", key, gotOne, diskEn[key].One)
		}
	}
	for _, id := range RootKeys() {
		key := string(id)
		if got := rootFallback(id); got != diskEn[key].Other {
			t.Errorf("rootFallback 漂移 %q: got=%q want=%q", key, got, diskEn[key].Other)
		}
	}
}

func TestNewCatalogFromEntriesContractAndValidation(t *testing.T) {
	en := map[string]Entry{
		"common.not_found": {One: "{count} host missing", Other: "{count} hosts missing"},
		"common.timeout":   {Other: "timed out"},
	}
	zh := map[string]Entry{
		"common.not_found": {Other: "缺少 {count} 台主机"},
		"common.timeout":   {Other: "操作超时"},
	}
	cat, err := NewCatalogFromEntries(en, zh)
	if err != nil || !cat.IsValid() {
		t.Fatalf("NewCatalogFromEntries 合法词库失败: cat=%v err=%v", cat, err)
	}
	// Mutating caller maps after construction must not affect the catalog.
	en["common.timeout"] = Entry{Other: "mutated"}
	zh["common.timeout"] = Entry{Other: "被篡改"}
	if got := cat.For(domi18n.LocaleEn).T(domi18n.KeyCommonTimeout); got != "timed out" {
		t.Fatalf("调用方修改入参 map 不得影响已构建 Catalog: got=%q", got)
	}
	if got := cat.For(domi18n.LocaleEn).TPlural(domi18n.KeyCommonNotFound, 1); got != "1 host missing" {
		t.Fatalf("NewCatalogFromEntries 复数单数渲染异常: got=%q", got)
	}
	if got := cat.For(domi18n.LocaleZh).T(domi18n.KeyCommonTimeout); got != "操作超时" {
		t.Fatalf("NewCatalogFromEntries 中文渲染异常: got=%q", got)
	}

	invalidCases := []struct {
		name string
		en   map[string]Entry
		zh   map[string]Entry
	}{
		{"empty_en", nil, map[string]Entry{"common.timeout": {Other: "超时"}}},
		{"empty_zh", map[string]Entry{"common.timeout": {Other: "ok"}}, nil},
		{"invalid_key", map[string]Entry{"BadKey": {Other: "ok"}}, map[string]Entry{"BadKey": {Other: "好"}}},
		{"empty_other", map[string]Entry{"common.timeout": {Other: "  "}}, map[string]Entry{"common.timeout": {Other: "超时"}}},
		{"blank_one", map[string]Entry{"common.timeout": {One: " ", Other: "ok"}}, map[string]Entry{"common.timeout": {Other: "超时"}}},
		{"bad_placeholder", map[string]Entry{"common.timeout": {Other: "bad {x"}}, map[string]Entry{"common.timeout": {Other: "超时"}}},
		{"plural_ph_mismatch", map[string]Entry{"common.timeout": {One: "one", Other: "{count} s"}}, map[string]Entry{"common.timeout": {Other: "{count} 秒"}}},
		{"asymmetric_keys", map[string]Entry{"common.timeout": {Other: "a"}, "common.canceled": {Other: "b"}}, map[string]Entry{"common.timeout": {Other: "甲"}}},
		{"cross_locale_ph_mismatch", map[string]Entry{"common.timeout": {Other: "bad {a}"}}, map[string]Entry{"common.timeout": {Other: "错 {b}"}}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if bad, badErr := NewCatalogFromEntries(tc.en, tc.zh); bad != nil || !errors.Is(badErr, ErrCatalogCorrupt) {
				t.Fatalf("非法输入 %s 应返回 ErrCatalogCorrupt, 实际 cat=%v err=%v", tc.name, bad, badErr)
			}
		})
	}
}
