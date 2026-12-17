package seamguard

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

type targetKey struct {
	ruleID  string
	pkgPath string
	name    string
}

type aliasTarget struct {
	name         string
	isLocalIdent bool
}

type pkgDecls struct {
	pkgFuncs map[string]bool
	pkgSyms  map[string]bool
	methods  map[string]map[string]bool
	fields   map[string]map[string]bool
	aliases  map[string]aliasTarget
}

// preventiveWildcardTargets 列举有意匹配当前尚未声明符号的 Receiver:"*" 预防性守卫
// （例如阻止调用方包新增同名本地窄接口绕过规范接缝）。每条豁免仍须满足：
// 1. 仅适用于 Receiver == "*"；2. PkgPath 是真实可加载的生产包；
// 3. Name 在同一规则的某个非通配具体目标上已通过真实存在性校验；4. 不得残留过期项。
func preventiveWildcardTargets() map[targetKey]string {
	return map[targetKey]string{
		{ruleID: "SG-01", pkgPath: xopsMod + "internal/entry/cli/clikit", name: "UpsertManagedNodeBundle"}:                       "防止 clikit 新增窄接口绕过 SG-01",
		{ruleID: "SG-01", pkgPath: xopsMod + "internal/entry/cli/cmdssh", name: "UpsertManagedNodeBundle"}:                       "防止 cmdssh 声明本地窄接口绕过 SG-01",
		{ruleID: "SG-01", pkgPath: xopsMod + "internal/entry/cli/cmdssh/internal/sshfmt", name: "UpsertManagedNodeBundle"}:       "防止 sshfmt 声明本地窄接口绕过 SG-01",
		{ruleID: "SG-01", pkgPath: xopsMod + "internal/entry/cli/cmdtransfer", name: "UpsertManagedNodeBundle"}:                  "防止 cmdtransfer 声明本地窄接口绕过 SG-01",
		{ruleID: "SG-01", pkgPath: xopsMod + "internal/entry/cli/cmdtransfer/internal/xferfmt", name: "UpsertManagedNodeBundle"}: "防止 xferfmt 声明本地窄接口绕过 SG-01",
	}
}

func TestDefaultRuleSymbolTargetsExistInRepo(t *testing.T) {
	repoRoot := findRepoRoot(t)
	rules := defaultRules()
	pkgPaths := collectTargetPkgPaths(rules)
	if len(pkgPaths) == 0 {
		t.Fatal("defaultRules() 未声明任何 SymbolTarget.PkgPath")
	}

	loaded := loadTargetPackages(t, repoRoot, pkgPaths)
	declsByPkg := make(map[string]*pkgDecls, len(loaded))
	for pkgPath, pkg := range loaded {
		declsByPkg[pkgPath] = indexPackageDecls(pkg.Syntax)
	}

	for _, msg := range validateRuleSymbolTargets(rules, declsByPkg, preventiveWildcardTargets()) {
		t.Error(msg)
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("获取当前工作目录失败: %v", err)
	}
	for {
		ok, statErr := hasRepoMarkers(dir)
		if statErr != nil {
			t.Fatalf("探测仓库根目录 %s 失败: %v", dir, statErr)
		}
		if ok {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("未找到仓库根目录（需同时存在 go.work、go.mod、core/go.mod 与 tools/xopsvet/go.mod）")
		}
		dir = parent
	}
}

func hasRepoMarkers(dir string) (bool, error) {
	for _, rel := range []string{
		"go.work",
		"go.mod",
		filepath.Join("core", "go.mod"),
		filepath.Join("tools", "xopsvet", "go.mod"),
	} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
	}
	return true, nil
}

func collectTargetPkgPaths(rules []SeamRule) []string {
	seen := make(map[string]bool)
	var out []string
	for _, r := range rules {
		for _, tgt := range r.Targets {
			if tgt.PkgPath == "" || seen[tgt.PkgPath] {
				continue
			}
			seen[tgt.PkgPath] = true
			out = append(out, tgt.PkgPath)
		}
	}
	slices.Sort(out)
	return out
}

func loadTargetPackages(t *testing.T, repoRoot string, pkgPaths []string) map[string]*packages.Package {
	t.Helper()
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax,
		Dir:  repoRoot,
		Env:  workspaceEnv(repoRoot),
		Fset: token.NewFileSet(),
	}
	pkgs, err := packages.Load(cfg, pkgPaths...)
	if err != nil {
		t.Fatalf("加载真实仓库目标包失败: %v", err)
	}
	byPath := make(map[string]*packages.Package, len(pkgs))
	for _, pkg := range pkgs {
		key := pkg.PkgPath
		if key == "" {
			key = pkg.ID
		}
		for _, pkgErr := range pkg.Errors {
			t.Errorf("目标包 %q 加载失败: %v", key, pkgErr)
		}
		byPath[key] = pkg
	}
	for _, pkgPath := range pkgPaths {
		pkg, ok := byPath[pkgPath]
		if !ok || len(pkg.Errors) > 0 {
			if !ok {
				t.Errorf("目标包 %q 未返回加载结果", pkgPath)
			}
			continue
		}
		if len(pkg.GoFiles) == 0 || len(pkg.Syntax) == 0 {
			t.Errorf("目标包 %q 不含任何生产 .go 源码文件", pkgPath)
			continue
		}
		if strings.HasPrefix(pkgPath, xopsMod) {
			verifyLocalPkgDir(t, repoRoot, pkgPath, pkg.GoFiles)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	return byPath
}

func workspaceEnv(repoRoot string) []string {
	base := os.Environ()
	env := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(k, "GOWORK") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOWORK="+filepath.Join(repoRoot, "go.work"))
}

func verifyLocalPkgDir(t *testing.T, repoRoot, pkgPath string, goFiles []string) {
	t.Helper()
	rel := strings.TrimPrefix(pkgPath, xopsMod)
	wantDir := filepath.Join(repoRoot, filepath.FromSlash(rel))
	wantInfo, err := os.Stat(wantDir)
	if err != nil {
		t.Errorf("仓库目标包目录不存在 %s（%s）: %v", wantDir, pkgPath, err)
		return
	}
	for _, f := range goFiles {
		gotDir := filepath.Dir(f)
		gotInfo, statErr := os.Stat(gotDir)
		if statErr != nil || !os.SameFile(gotInfo, wantInfo) {
			t.Errorf("目标包 %q 解析到了非当前工作区目录 %s（期望 %s，可能被 GOWORK=off 回落到模块缓存）", pkgPath, gotDir, wantDir)
			return
		}
	}
}

func indexPackageDecls(files []*ast.File) *pkgDecls {
	d := &pkgDecls{
		pkgFuncs: make(map[string]bool),
		pkgSyms:  make(map[string]bool),
		methods:  make(map[string]map[string]bool),
		fields:   make(map[string]map[string]bool),
		aliases:  make(map[string]aliasTarget),
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok {
				d.indexGenDecl(gd)
			}
		}
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				d.indexFuncDecl(fd)
			}
		}
	}
	return d
}

func (d *pkgDecls) indexGenDecl(gd *ast.GenDecl) {
	for _, spec := range gd.Specs {
		switch s := spec.(type) {
		case *ast.ValueSpec:
			if gd.Tok != token.VAR && gd.Tok != token.CONST {
				continue
			}
			for _, id := range s.Names {
				if id != nil && id.Name != "_" {
					d.pkgSyms[id.Name] = true
				}
			}
		case *ast.TypeSpec:
			d.indexTypeSpec(s)
		}
	}
}

func (d *pkgDecls) indexTypeSpec(ts *ast.TypeSpec) {
	if ts == nil || ts.Name == nil || ts.Name.Name == "_" {
		return
	}
	typeName := ts.Name.Name
	d.pkgSyms[typeName] = true
	if ts.Assign.IsValid() {
		// seamguard 经 UnwrapNamedType / types.Unalias 解包别名，别名本身不会作为接收者或字段属主命中。
		if target, ok := localIdentBase(ts.Type); ok {
			d.aliases[typeName] = aliasTarget{name: target, isLocalIdent: true}
		} else {
			d.aliases[typeName] = aliasTarget{}
		}
		return
	}
	switch body := ast.Unparen(ts.Type).(type) {
	case *ast.InterfaceType:
		d.indexInterfaceMethods(typeName, body)
	case *ast.StructType:
		d.indexStructFields(typeName, body)
	}
}

func (d *pkgDecls) indexInterfaceMethods(typeName string, iface *ast.InterfaceType) {
	if iface == nil || iface.Methods == nil {
		return
	}
	// 仅收录接口自身显式声明的方法；嵌入接口的方法在 go/types 中属于被嵌入接口的 declaredRecvName。
	for _, field := range iface.Methods.List {
		for _, id := range field.Names {
			if id != nil && id.Name != "_" {
				addNestedSet(d.methods, typeName, id.Name)
			}
		}
	}
}

func (d *pkgDecls) indexStructFields(typeName string, st *ast.StructType) {
	if st == nil || st.Fields == nil {
		return
	}
	for _, field := range st.Fields.List {
		if len(field.Names) == 0 {
			if emb := embeddedFieldName(field.Type); emb != "" && emb != "_" {
				addNestedSet(d.fields, typeName, emb)
			}
			continue
		}
		for _, id := range field.Names {
			if id != nil && id.Name != "_" {
				addNestedSet(d.fields, typeName, id.Name)
			}
		}
	}
}

func (d *pkgDecls) indexFuncDecl(fd *ast.FuncDecl) {
	if fd == nil || fd.Name == nil || fd.Name.Name == "_" {
		return
	}
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		d.pkgFuncs[fd.Name.Name] = true
		d.pkgSyms[fd.Name.Name] = true
		return
	}
	recv, ok := localIdentBase(fd.Recv.List[0].Type)
	if !ok || recv == "_" {
		return
	}
	addNestedSet(d.methods, d.resolveLocalAlias(recv), fd.Name.Name)
}

func (d *pkgDecls) resolveLocalAlias(name string) string {
	cur := name
	for range len(d.aliases) + 1 {
		target, isAlias := d.aliases[cur]
		if !isAlias || !target.isLocalIdent || target.name == "" {
			return cur
		}
		cur = target.name
	}
	return cur
}

func localIdentBase(expr ast.Expr) (string, bool) {
	cur := expr
	for {
		switch node := cur.(type) {
		case *ast.ParenExpr:
			cur = node.X
		case *ast.StarExpr:
			cur = node.X
		case *ast.IndexExpr:
			cur = node.X
		case *ast.IndexListExpr:
			cur = node.X
		case *ast.Ident:
			return node.Name, node.Name != ""
		default:
			return "", false
		}
	}
}

func addNestedSet(m map[string]map[string]bool, outer, inner string) {
	sub := m[outer]
	if sub == nil {
		sub = make(map[string]bool)
		m[outer] = sub
	}
	sub[inner] = true
}

func validateRuleSymbolTargets(rules []SeamRule, declsByPkg map[string]*pkgDecls, preventive map[targetKey]string) []string {
	var errs []string
	usedPreventive := make(map[targetKey]bool, len(preventive))
	for _, r := range rules {
		verifiedConcrete := make(map[string]bool)
		var wildcards []SymbolTarget
		for _, tgt := range r.Targets {
			if tgt.Receiver == "*" {
				wildcards = append(wildcards, tgt)
				continue
			}
			for _, name := range tgt.Names {
				if msg := checkConcreteTarget(r.ID, r.Kind, tgt.PkgPath, tgt.Receiver, name, declsByPkg); msg != "" {
					errs = append(errs, msg)
					continue
				}
				verifiedConcrete[name] = true
			}
		}
		for _, tgt := range wildcards {
			for _, name := range tgt.Names {
				if msg := checkWildcardTarget(r.ID, r.Kind, tgt.PkgPath, name, declsByPkg, verifiedConcrete, preventive, usedPreventive); msg != "" {
					errs = append(errs, msg)
				}
			}
		}
	}
	for _, key := range sortedUnusedKeys(preventive, usedPreventive) {
		errs = append(errs, fmt.Sprintf("preventiveWildcardTargets 存在未使用的过期项: rule=%s pkg=%s name=%s", key.ruleID, key.pkgPath, key.name))
	}
	return errs
}

func checkConcreteTarget(ruleID string, kind RuleKind, pkgPath, recv, name string, declsByPkg map[string]*pkgDecls) string {
	decls, ok := declsByPkg[pkgPath]
	if !ok || decls == nil {
		return fmt.Sprintf("%s: 目标包 %q 未加载（receiver=%q name=%q）", ruleID, pkgPath, recv, name)
	}
	if kind == RuleKindReturnSymbol && recv != "" {
		return fmt.Sprintf("%s: RuleKindReturnSymbol 仅匹配包级符号，Receiver=%q 永远不会命中（%s.%s）", ruleID, recv, pkgPath, name)
	}
	if !supportsSymbolTargets(kind) {
		return fmt.Sprintf("%s: 规则类型 %d 不消费 SymbolTarget（%s receiver=%q name=%q）", ruleID, kind, pkgPath, recv, name)
	}
	if decls.matchesConcrete(kind, recv, name) {
		return ""
	}
	return fmt.Sprintf("%s: 真实源码中不存在目标符号 pkg=%q receiver=%q name=%q（kind=%d）", ruleID, pkgPath, recv, name, kind)
}

func checkWildcardTarget(
	ruleID string,
	kind RuleKind,
	pkgPath, name string,
	declsByPkg map[string]*pkgDecls,
	verifiedConcrete map[string]bool,
	preventive map[targetKey]string,
	usedPreventive map[targetKey]bool,
) string {
	decls, ok := declsByPkg[pkgPath]
	if !ok || decls == nil {
		return fmt.Sprintf("%s: 通配目标包 %q 未加载（name=%q）", ruleID, pkgPath, name)
	}
	if !supportsSymbolTargets(kind) {
		return fmt.Sprintf("%s: 规则类型 %d 不消费 SymbolTarget（%s receiver=\"*\" name=%q）", ruleID, kind, pkgPath, name)
	}
	key := targetKey{ruleID: ruleID, pkgPath: pkgPath, name: name}
	_, isPreventive := preventive[key]
	if isPreventive {
		usedPreventive[key] = true
	}
	exists := decls.matchesWildcard(kind, name)
	if isPreventive {
		if exists {
			return fmt.Sprintf("%s: preventiveWildcardTargets 中的 %s.*.%s 已在源码中存在，请移除豁免", ruleID, pkgPath, name)
		}
		if !verifiedConcrete[name] {
			return fmt.Sprintf("%s: 预防性通配目标 %s.*.%s 缺少同规则内已验证的具体目标锚点", ruleID, pkgPath, name)
		}
		return ""
	}
	if !exists {
		return fmt.Sprintf("%s: 真实源码中不存在通配目标符号 pkg=%q receiver=\"*\" name=%q（kind=%d）", ruleID, pkgPath, name, kind)
	}
	return ""
}

func supportsSymbolTargets(kind RuleKind) bool {
	switch kind {
	case RuleKindCall, RuleKindCallArgPrefix, RuleKindCallArgExact, RuleKindSymbolUse, RuleKindReturnSymbol:
		return true
	default:
		return false
	}
}

func (d *pkgDecls) matchesConcrete(kind RuleKind, recv, name string) bool {
	if recv == "" {
		if isCallRuleKind(kind) {
			return d.pkgFuncs[name]
		}
		return d.pkgSyms[name]
	}
	if d.methods[recv][name] {
		return true
	}
	return kind == RuleKindSymbolUse && d.fields[recv][name]
}

func (d *pkgDecls) matchesWildcard(kind RuleKind, name string) bool {
	if isCallRuleKind(kind) {
		return d.pkgFuncs[name] || hasNestedMember(d.methods, name)
	}
	if kind == RuleKindReturnSymbol {
		return d.pkgSyms[name]
	}
	return d.pkgSyms[name] || hasNestedMember(d.methods, name) || hasNestedMember(d.fields, name)
}

func isCallRuleKind(kind RuleKind) bool {
	return kind == RuleKindCall || kind == RuleKindCallArgPrefix || kind == RuleKindCallArgExact
}

func hasNestedMember(m map[string]map[string]bool, member string) bool {
	for _, sub := range m {
		if sub[member] {
			return true
		}
	}
	return false
}

func sortedUnusedKeys(all map[targetKey]string, used map[targetKey]bool) []targetKey {
	var unused []targetKey
	for k := range all {
		if !used[k] {
			unused = append(unused, k)
		}
	}
	slices.SortFunc(unused, func(a, b targetKey) int {
		if c := strings.Compare(a.ruleID, b.ruleID); c != 0 {
			return c
		}
		if c := strings.Compare(a.pkgPath, b.pkgPath); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	return unused
}

func TestValidateRuleSymbolTargetsSemantics(t *testing.T) {
	declsByPkg := map[string]*pkgDecls{
		"example.com/p": parseInlinePkgDecls(t, map[string]string{
			"a.go": strings.Join([]string{
				"package p",
				"const MyConst = 1",
				"var MyVar = 2",
				"var FnVar = func() {}",
				"func TopFunc() {}",
				"type TopAlias = int",
				"type RootHandle interface { AppendLine() }",
				"type SubHandle interface { RootHandle }",
				"type AliasHandle = RootHandle",
				"type UnnamedIface = interface { AppendLine() }",
				"type Inner struct { InnerField int }",
				"type Outer struct { Inner; DirectField int; FnField func() }",
				"func (*Outer) PtrMethod() {}",
				"type Box[T any] struct{}",
				"func (*Box[T]) GenMethod() {}",
				"type rootHandle struct{}",
				"func (*rootHandle) AppendLine() {}",
				"func (LocalAlias) AliasedMethod() {}",
				"type _ struct{}",
			}, "\n"),
			"b.go": strings.Join([]string{
				"package p",
				"type Real struct{}",
				"type LocalAlias = Real",
			}, "\n"),
		}),
		"example.com/caller": parseInlinePkgDecls(t, map[string]string{
			"c.go": "package caller\nfunc ok() {}\n",
		}),
	}

	validCases := []struct {
		name       string
		rule       SeamRule
		preventive map[targetKey]string
	}{
		{
			name: "call_top_and_methods_and_alias_recv_resolved",
			rule: SeamRule{
				ID:   "T-1",
				Kind: RuleKindCall,
				Targets: []SymbolTarget{
					{PkgPath: "example.com/p", Names: []string{"TopFunc"}},
					{PkgPath: "example.com/p", Receiver: "RootHandle", Names: []string{"AppendLine"}},
					{PkgPath: "example.com/p", Receiver: "Outer", Names: []string{"PtrMethod"}},
					{PkgPath: "example.com/p", Receiver: "Box", Names: []string{"GenMethod"}},
					{PkgPath: "example.com/p", Receiver: "Real", Names: []string{"AliasedMethod"}},
					{PkgPath: "example.com/p", Receiver: "*", Names: []string{"AppendLine"}},
				},
			},
		},
		{
			name: "symbol_use_all_kinds_and_fields",
			rule: SeamRule{
				ID:   "T-2",
				Kind: RuleKindSymbolUse,
				Targets: []SymbolTarget{
					{PkgPath: "example.com/p", Names: []string{"MyConst", "MyVar", "TopFunc", "TopAlias"}},
					{PkgPath: "example.com/p", Receiver: "Outer", Names: []string{"DirectField", "Inner", "PtrMethod"}},
				},
			},
		},
		{
			name: "return_symbol_pkg_level",
			rule: SeamRule{
				ID:      "T-3",
				Kind:    RuleKindReturnSymbol,
				Targets: []SymbolTarget{{PkgPath: "example.com/p", Names: []string{"MyVar"}}},
			},
		},
		{
			name: "preventive_wildcard_with_concrete_anchor",
			rule: SeamRule{
				ID:   "T-4",
				Kind: RuleKindCall,
				Targets: []SymbolTarget{
					{PkgPath: "example.com/p", Receiver: "RootHandle", Names: []string{"AppendLine"}},
					{PkgPath: "example.com/caller", Receiver: "*", Names: []string{"AppendLine"}},
				},
			},
			preventive: map[targetKey]string{
				{ruleID: "T-4", pkgPath: "example.com/caller", name: "AppendLine"}: "guard",
			},
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if errs := validateRuleSymbolTargets([]SeamRule{tc.rule}, declsByPkg, tc.preventive); len(errs) != 0 {
				t.Fatalf("期望通过，实际失败: %v", errs)
			}
		})
	}

	invalidCases := []struct {
		name       string
		rule       SeamRule
		preventive map[targetKey]string
	}{
		{
			name: "scoped_root_handle_typo",
			rule: SeamRule{ID: "B-1", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "ScopedRootHandle", Names: []string{"AppendLine"}}}},
		},
		{
			name: "embedded_interface_method_rejected",
			rule: SeamRule{ID: "B-2", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "SubHandle", Names: []string{"AppendLine"}}}},
		},
		{
			name: "alias_receiver_rejected",
			rule: SeamRule{ID: "B-3", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "AliasHandle", Names: []string{"AppendLine"}}}},
		},
		{
			name: "local_alias_receiver_rejected",
			rule: SeamRule{ID: "B-4", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "LocalAlias", Names: []string{"AliasedMethod"}}}},
		},
		{
			name: "unnamed_iface_alias_rejected",
			rule: SeamRule{ID: "B-5", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "UnnamedIface", Names: []string{"AppendLine"}}}},
		},
		{
			name: "call_targets_func_var_rejected",
			rule: SeamRule{ID: "B-6", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Names: []string{"FnVar"}}}},
		},
		{
			name: "call_targets_struct_func_field_rejected",
			rule: SeamRule{ID: "B-7", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "Outer", Names: []string{"FnField"}}}},
		},
		{
			name: "promoted_struct_field_rejected",
			rule: SeamRule{ID: "B-8", Kind: RuleKindSymbolUse, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "Outer", Names: []string{"InnerField"}}}},
		},
		{
			name: "return_symbol_with_receiver_rejected",
			rule: SeamRule{ID: "B-9", Kind: RuleKindReturnSymbol, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "Outer", Names: []string{"PtrMethod"}}}},
		},
		{
			name: "unlisted_missing_wildcard_rejected",
			rule: SeamRule{ID: "B-10", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/caller", Receiver: "*", Names: []string{"AppendLine"}}}},
		},
		{
			name:       "preventive_wildcard_without_anchor_rejected",
			rule:       SeamRule{ID: "B-11", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/caller", Receiver: "*", Names: []string{"AppendLine"}}}},
			preventive: map[targetKey]string{{ruleID: "B-11", pkgPath: "example.com/caller", name: "AppendLine"}: "no anchor"},
		},
		{
			name: "preventive_wildcard_stale_when_symbol_exists",
			rule: SeamRule{ID: "B-12", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "*", Names: []string{"AppendLine"}}}},
			preventive: map[targetKey]string{
				{ruleID: "B-12", pkgPath: "example.com/p", name: "AppendLine"}: "already exists",
			},
		},
		{
			name:       "preventive_wildcard_cannot_exempt_concrete",
			rule:       SeamRule{ID: "B-13", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/p", Receiver: "ScopedRootHandle", Names: []string{"AppendLine"}}}},
			preventive: map[targetKey]string{{ruleID: "B-13", pkgPath: "example.com/p", name: "AppendLine"}: "must not exempt"},
		},
		{
			name:       "unused_preventive_entry_rejected",
			rule:       SeamRule{ID: "B-14", Kind: RuleKindRawANSISGR},
			preventive: map[targetKey]string{{ruleID: "B-14", pkgPath: "example.com/caller", name: "AppendLine"}: "stale"},
		},
		{
			name: "missing_pkg_rejected",
			rule: SeamRule{ID: "B-15", Kind: RuleKindCall, Targets: []SymbolTarget{{PkgPath: "example.com/missing", Names: []string{"Foo"}}}},
		},
		{
			name: "blank_ident_rejected",
			rule: SeamRule{ID: "B-16", Kind: RuleKindSymbolUse, Targets: []SymbolTarget{{PkgPath: "example.com/p", Names: []string{"_"}}}},
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if errs := validateRuleSymbolTargets([]SeamRule{tc.rule}, declsByPkg, tc.preventive); len(errs) == 0 {
				t.Fatalf("期望拒绝，实际通过: rule=%+v", tc.rule)
			}
		})
	}
}

func parseInlinePkgDecls(t *testing.T, files map[string]string) *pkgDecls {
	t.Helper()
	fset := token.NewFileSet()
	parsed := make([]*ast.File, 0, len(files))
	for name, src := range files {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("解析内联文件 %s 失败: %v", name, err)
		}
		parsed = append(parsed, f)
	}
	return indexPackageDecls(parsed)
}
