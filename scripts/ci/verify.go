//go:build ignore

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

var replaceDirectiveRE = regexp.MustCompile(`(?m)^\s*replace(?:\s|\()`)

type options struct {
	stage, pkg, dstSeeds, tlaJar               string
	crossOS, formalModules                     []string
	verbose, skipLint, goworkOff, test, reqTLC bool
}

type verifyRunner struct {
	repoRoot     string
	opts         options
	vettoolBuilt bool
}

type cmdStep struct {
	name string
	args []string
}

var golangciLintArgs = []string{"run", "--max-issues-per-linter=0", "--max-same-issues=0", "./..."}

func main() {
	if err := runMain(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "[verify] ERROR: %v\n", err)
		os.Exit(1)
	}
}

func runMain(args []string) error {
	opts, err := parseOptions(args)
	if err != nil {
		return err
	}
	repoRoot, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("获取工作目录失败: %w", err)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		return errors.New("请在仓库根目录执行 verify.go（未找到 go.mod）")
	}
	if err := runSelfCheck(repoRoot, opts.goworkOff); err != nil {
		return err
	}
	if err := checkNoReplaceDirectives(repoRoot); err != nil {
		return err
	}
	if err := checkModuleConventions(repoRoot); err != nil {
		return err
	}
	if opts.test {
		if err := runInternalSelfTest(repoRoot); err != nil {
			return err
		}
		fmt.Println("[verify] self-test PASS")
		return nil
	}
	return (&verifyRunner{repoRoot: repoRoot, opts: opts}).executeStage()
}

func parseOptions(args []string) (options, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var opts options
	var crossOSRaw, formalModulesRaw string
	fs.StringVar(&opts.stage, "stage", "all", "执行阶段: xopsvet|core|root|e2e|cross|dst|formal|all")
	fs.StringVar(&opts.pkg, "pkg", "./...", "传递给 core/root/e2e go test 的包匹配模式")
	fs.StringVar(&crossOSRaw, "cross-os", "windows,darwin,freebsd", "传递给 --stage=cross 的目标平台子集（逗号分隔）: windows|darwin|freebsd")
	fs.StringVar(&formalModulesRaw, "formal-module", "", "传递给 --stage=formal 的 TLA+ 模块子集（逗号分隔，空表示全量）")
	fs.StringVar(&opts.tlaJar, "tla-jar", strings.TrimSpace(os.Getenv("TLA2TOOLS_JAR")), "传递给 --stage=formal 的 tla2tools.jar 路径（默认自动探测 ~/.cache/tlaplus/tla2tools.jar）")
	fs.BoolVar(&opts.reqTLC, "require-tlc", false, "在 --stage=formal 中要求必须找到 tla2tools.jar 并执行 TLC 模型检验")
	fs.BoolVar(&opts.verbose, "verbose", false, "向 go test 透传 -v 输出详细用例日志")
	fs.BoolVar(&opts.skipLint, "skip-lint", false, "跳过 golangci-lint（适配外部 lint Action 或无 lint Runner）")
	fs.BoolVar(&opts.goworkOff, "gowork-off", false, "对根 CLI 模块也强制 GOWORK=off（正式发版锁 core/v1.x.y Tag 验收）")
	fs.BoolVar(&opts.test, "self-test", false, "仅执行 verify.go 自检、replace 守卫与内部不变量测试")
	fs.StringVar(&opts.dstSeeds, "dst-seeds", strings.TrimSpace(os.Getenv("XOPS_DST_SEEDS")), "传递给 --stage=dst 的 XOPS_DST_SEEDS 种子数")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("存在未识别的位置参数: %v", fs.Args())
	}
	if err := validateStage(opts.stage); err != nil {
		return options{}, err
	}
	crossOS, err := parseCrossOS(crossOSRaw)
	if err != nil {
		return options{}, err
	}
	opts.crossOS = crossOS
	formalMods, err := parseFormalModules(formalModulesRaw)
	if err != nil {
		return options{}, err
	}
	opts.formalModules = formalMods
	if strings.TrimSpace(opts.pkg) == "" {
		opts.pkg = "./..."
	}
	if strings.TrimSpace(opts.dstSeeds) == "" {
		opts.dstSeeds = "10000"
	}
	return opts, nil
}

func validateStage(stage string) error {
	if valid := []string{"xopsvet", "core", "root", "e2e", "cross", "dst", "formal", "all"}; !slices.Contains(valid, stage) {
		return fmt.Errorf("未知 --stage=%q，合法值: %s", stage, strings.Join(valid, "|"))
	}
	return nil
}

func parseFormalModules(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var mods []string
	for part := range strings.SplitSeq(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, fmt.Errorf("无效 --formal-module=%q（存在空项）", raw)
		}
		if !slices.Contains(mods, name) {
			mods = append(mods, name)
		}
	}
	return mods, nil
}

func parseCrossOS(raw string) ([]string, error) {
	allowed := []string{"windows", "darwin", "freebsd"}
	var targets []string
	for part := range strings.SplitSeq(raw, ",") {
		goos := strings.TrimSpace(part)
		if goos == "" {
			return nil, fmt.Errorf("无效 --cross-os=%q（存在空项，合法值: %s）", raw, strings.Join(allowed, ","))
		}
		if !slices.Contains(allowed, goos) {
			return nil, fmt.Errorf("未知 --cross-os 目标 %q，合法值: %s", goos, strings.Join(allowed, ","))
		}
		if !slices.Contains(targets, goos) {
			targets = append(targets, goos)
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("--cross-os 不能为空，合法值: %s", strings.Join(allowed, ","))
	}
	return targets, nil
}

func runSelfCheck(repoRoot string, goworkOff bool) error {
	const verifyRel = "./scripts/ci/verify.go"
	const pkgRel = "./scripts/release/package.go"
	const distgenRel = "./scripts/release/distgen.go"
	const i18nGenRel = "./scripts/gen/i18n/gen.go"
	scripts := []string{verifyRel}
	hasPkgScript := pathExists(filepath.Join(repoRoot, "scripts", "release", "package.go"))
	if hasPkgScript {
		scripts = append(scripts, pkgRel)
	}
	hasDistgenScript := pathExists(filepath.Join(repoRoot, "scripts", "release", "distgen.go"))
	if hasDistgenScript {
		scripts = append(scripts, distgenRel)
	}
	hasI18nGenScript := pathExists(filepath.Join(repoRoot, "scripts", "gen", "i18n", "gen.go"))
	if hasI18nGenScript {
		scripts = append(scripts, i18nGenRel)
	}
	fmt.Printf("[verify] self-check: gofmt & go vet %s\n", strings.Join(scripts, " "))
	env := buildEnv(goworkOff)
	out, err := captureCmd(repoRoot, env, "gofmt", append([]string{"-l"}, scripts...)...)
	if err != nil {
		return fmt.Errorf("gofmt 自检失败: %w", err)
	}
	if s := strings.TrimSpace(out); s != "" {
		return fmt.Errorf("脚本未经 gofmt 格式化: %s", s)
	}
	for _, scriptRel := range scripts {
		if err := runCmd(repoRoot, env, "go", "vet", scriptRel); err != nil {
			return err
		}
	}
	if hasPkgScript {
		if err := runCmd(repoRoot, env, "go", "run", pkgRel, "self-test"); err != nil {
			return err
		}
	}
	if hasDistgenScript {
		if err := runCmd(repoRoot, env, "go", "run", distgenRel, "self-test"); err != nil {
			return err
		}
	}
	if hasI18nGenScript {
		if err := runCmd(repoRoot, env, "go", "run", i18nGenRel, "self-test"); err != nil {
			return err
		}
		if !goworkOff {
			if err := runCmd(repoRoot, env, "go", "run", i18nGenRel, "--check"); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkNoReplaceDirectives(repoRoot string) error {
	for _, rel := range []string{"go.mod", "go.work", filepath.Join("core", "go.mod"), filepath.Join("tools", "xopsvet", "go.mod")} {
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("读取 %s 失败: %w", rel, err)
		}
		if hasReplaceDirective(data) {
			return fmt.Errorf("禁止在 %s 中声明 replace 指令（请通过 go.work 或正式 Tag 管理依赖）", filepath.ToSlash(rel))
		}
	}
	return nil
}

func hasReplaceDirective(content []byte) bool { return replaceDirectiveRE.Match(content) }

func checkModuleConventions(repoRoot string) error {
	var wantGoVer string
	for _, rel := range []string{"go.mod", filepath.Join("core", "go.mod"), filepath.Join("tools", "xopsvet", "go.mod")} {
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("读取 %s 失败: %w", rel, err)
		}
		modPath, goVer := parseGoModHeader(string(data))
		if rel == filepath.Join("core", "go.mod") && modPath != "github.com/wentf9/xops-cli/core" {
			return fmt.Errorf("core/go.mod 模块路径 %q 违反 SIV 约定（须为 github.com/wentf9/xops-cli/core）", modPath)
		}
		if goVer == "" {
			return fmt.Errorf("%s 缺少 go 版本声明", filepath.ToSlash(rel))
		}
		if wantGoVer == "" {
			wantGoVer = goVer
		} else if goVer != wantGoVer {
			return fmt.Errorf("%s 的 go 版本 %q 与根 go.mod (%q) 不一致", filepath.ToSlash(rel), goVer, wantGoVer)
		}
	}
	return nil
}

func parseGoModHeader(content string) (modPath, goVer string) {
	for line := range strings.SplitSeq(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "module" && modPath == "" {
			modPath = fields[1]
		}
		if fields[0] == "go" && goVer == "" {
			goVer = fields[1]
		}
	}
	return modPath, goVer
}

func (r *verifyRunner) executeStage() error {
	switch r.opts.stage {
	case "xopsvet":
		return r.runXopsvetStage()
	case "core":
		return r.runCoreStage(r.opts.pkg)
	case "root":
		return r.runRootStage(r.opts.pkg)
	case "e2e":
		return r.runE2EStage(r.opts.pkg)
	case "cross":
		return r.runCrossStage()
	case "dst":
		return r.runDSTStage()
	case "formal":
		return r.runFormalStage()
	case "all":
		if err := r.runXopsvetStage(); err != nil {
			return err
		}
		corePkg, rootPkg, err := resolveAllStagePkgs(r.repoRoot, r.opts.pkg)
		if err != nil {
			return err
		}
		if corePkg != "" {
			if err := r.runCoreStage(corePkg); err != nil {
				return err
			}
		}
		if rootPkg != "" {
			return r.runRootStage(rootPkg)
		}
		return nil
	default:
		return validateStage(r.opts.stage)
	}
}

func resolveAllStagePkgs(repoRoot, pkg string) (corePkg, rootPkg string, err error) {
	norm := strings.TrimSpace(filepath.ToSlash(pkg))
	if norm == "" || norm == "./..." || norm == "..." {
		return "./...", "./...", nil
	}
	if slices.Contains(strings.Split(norm, "/"), "..") {
		return "", "", fmt.Errorf("--pkg=%q 禁止包含路径穿越段 '..'", pkg)
	}
	if !strings.HasPrefix(norm, "./") && norm != "." {
		norm = "./" + strings.TrimPrefix(norm, "/")
	}
	if norm == "./core" || norm == "./core/..." || strings.HasPrefix(norm, "./core/") {
		sub := "." + strings.TrimPrefix(norm, "./core")
		if hasGoFiles(filepath.Join(repoRoot, "core", pkgDirRel(sub))) {
			return sub, "", nil
		}
		return "", "", fmt.Errorf("--pkg=%q 指向 core/ 但未找到 Go 源码目录", pkg)
	}
	rel := pkgDirRel(norm)
	if hasGoFiles(filepath.Join(repoRoot, "core", rel)) {
		corePkg = norm
	}
	if hasRootGoFiles(repoRoot) && hasGoFiles(filepath.Join(repoRoot, rel)) {
		rootPkg = norm
	}
	if corePkg == "" && rootPkg == "" {
		return "", "", fmt.Errorf("--stage=all 下的 --pkg=%q 在 core/ 与根模块中均未匹配到含 .go 文件的目录", pkg)
	}
	return corePkg, rootPkg, nil
}

func pkgDirRel(pkg string) string {
	if s := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(pkg, "/..."), "..."), "./"); s != "." {
		return filepath.FromSlash(s)
	}
	return ""
}

func (r *verifyRunner) runXopsvetStage() error {
	xopsDir := filepath.Join(r.repoRoot, "tools", "xopsvet")
	if !hasGoFiles(filepath.Join(xopsDir, "cmd", "xopsvet")) {
		fmt.Println("[verify] skip xopsvet: tools/xopsvet/cmd/xopsvet 尚无 Go 源码")
		return nil
	}
	vettool := vettoolPath(r.repoRoot)
	if err := os.MkdirAll(filepath.Dir(vettool), 0o755); err != nil {
		return err
	}
	fmt.Println("[verify] === Stage: xopsvet (GOWORK=off) ===")
	steps := []cmdStep{
		{"go", goTestArgs(r.opts.verbose, "./...")},
		{"go", []string{"build", "-o", vettool, "./cmd/xopsvet"}},
		{"go", []string{"vet", "-vettool=" + vettool, "./..."}},
	}
	if !r.opts.skipLint {
		steps = append(steps, cmdStep{"golangci-lint", golangciLintArgs})
	}
	if err := runSteps(xopsDir, buildEnv(true), steps); err != nil {
		return err
	}
	r.vettoolBuilt = true
	return nil
}

func (r *verifyRunner) ensureVettool() (string, bool, error) {
	xopsDir := filepath.Join(r.repoRoot, "tools", "xopsvet")
	if !hasGoFiles(filepath.Join(xopsDir, "cmd", "xopsvet")) {
		return "", false, nil
	}
	vettool := vettoolPath(r.repoRoot)
	if r.vettoolBuilt && pathExists(vettool) {
		return vettool, true, nil
	}
	if err := os.MkdirAll(filepath.Dir(vettool), 0o755); err != nil {
		return "", false, err
	}
	fmt.Printf("[verify] building xopsvet -> %s\n", vettool)
	if err := runCmd(xopsDir, buildEnv(true), "go", "build", "-o", vettool, "./cmd/xopsvet"); err != nil {
		return "", false, err
	}
	r.vettoolBuilt = true
	return vettool, true, nil
}

func (r *verifyRunner) runCoreStage(pkg string) error {
	dir := filepath.Join(r.repoRoot, "core")
	return r.runModuleStage(dir, "core (GOWORK=off)", pkg, true, hasGoFiles(dir), false, "core/ 尚无 Go 源码", nil)
}

func (r *verifyRunner) runRootStage(pkg string) error {
	label := "root (go.work)"
	if r.opts.goworkOff {
		label = "root (GOWORK=off)"
	}
	binTargets := rootBinaryTargets(r.repoRoot)
	return r.runModuleStage(r.repoRoot, label, pkg, r.opts.goworkOff, hasRootGoFiles(r.repoRoot), len(binTargets) > 0, "根 CLI 模块（cmd/xops、cmd/xops-migrate 与 internal/）尚无 Go 源码", binTargets)
}

func (r *verifyRunner) runE2EStage(pkg string) error {
	if !hasRootGoFiles(r.repoRoot) {
		fmt.Println("[verify] skip e2e: 根 CLI 模块（cmd/xops、cmd/xops-migrate 与 internal/）尚无 Go 源码")
		return nil
	}
	vettool, hasVet, err := r.ensureVettool()
	if err != nil {
		return err
	}
	e2ePkg := resolveE2EStagePkg(pkg)
	label := "e2e (go.work)"
	if r.opts.goworkOff {
		label = "e2e (GOWORK=off)"
	}
	fmt.Printf("[verify] === Stage: %s, pkg=%s ===\n", label, e2ePkg)
	var steps []cmdStep
	if hasVet && vettool != "" {
		steps = append(steps, cmdStep{"go", []string{"vet", "-tags=e2e", "-vettool=" + vettool, e2ePkg}})
	}
	if !r.opts.skipLint {
		steps = append(steps, cmdStep{"golangci-lint", []string{"run", "--max-issues-per-linter=0", "--max-same-issues=0", e2ePkg}})
	}
	steps = append(steps, cmdStep{"go", goTestWithTagsArgs(r.opts.verbose, "e2e", e2ePkg)})
	return runSteps(r.repoRoot, buildEnv(r.opts.goworkOff), steps)
}

func resolveE2EStagePkg(pkg string) string {
	norm := strings.TrimSpace(filepath.ToSlash(pkg))
	if norm == "" || norm == "./..." || norm == "..." {
		return "./cmd/..."
	}
	return norm
}

func (r *verifyRunner) runModuleStage(modDir, label, pkg string, goworkOff, present, vetE2E bool, skipMsg string, binTargets []string) error {
	if !present {
		fmt.Println("[verify] skip:", skipMsg)
		return nil
	}
	vettool, hasVet, err := r.ensureVettool()
	if err != nil {
		return err
	}
	fmt.Printf("[verify] === Stage: %s, pkg=%s ===\n", label, pkg)
	return withTempDir("xops-verify-bin-*", func(tmpDir string) error {
		steps := append(crossTargetSteps(vettool, hasVet, !r.opts.skipLint, vetE2E, binaryBuildSteps(tmpDir, runtime.GOOS, binTargets)), cmdStep{"go", goTestArgs(r.opts.verbose, pkg)})
		return runSteps(modDir, buildEnv(goworkOff), steps)
	})
}

func (r *verifyRunner) runCrossStage() error {
	xopsDir, coreDir := filepath.Join(r.repoRoot, "tools", "xopsvet"), filepath.Join(r.repoRoot, "core")
	vettool, hasVet, err := r.ensureVettool()
	if err != nil {
		return err
	}
	rootTargets := rootBinaryTargets(r.repoRoot)
	fmt.Printf("[verify] === Stage: cross (%s cross-build, cross-vet & cross-lint, CGO_ENABLED=0) ===\n", strings.Join(r.opts.crossOS, ", "))
	return withTempDir("xops-verify-cross-*", func(tmpDir string) error {
		for _, goos := range r.opts.crossOS {
			extra := []string{"GOOS=" + goos, "GOARCH=amd64", "CGO_ENABLED=0"}
			offEnv := buildEnv(true, extra...)
			for _, t := range []struct {
				on, vet, lint, vetE2E bool
				dir                   string
				env                   []string
				extraBuilds           []cmdStep
			}{
				{hasGoFiles(filepath.Join(xopsDir, "cmd", "xopsvet")), false, false, false, xopsDir, offEnv, nil},
				{hasGoFiles(coreDir), hasVet, !r.opts.skipLint, false, coreDir, offEnv, nil},
				{hasRootGoFiles(r.repoRoot), hasVet, !r.opts.skipLint, len(rootTargets) > 0, r.repoRoot, buildEnv(r.opts.goworkOff, extra...), binaryBuildSteps(filepath.Join(tmpDir, goos), goos, rootTargets)},
			} {
				if t.on {
					if err := runSteps(t.dir, t.env, crossTargetSteps(vettool, t.vet, t.lint, t.vetE2E, t.extraBuilds)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func crossTargetSteps(vettool string, runVet, runLint, vetE2E bool, extraBuilds []cmdStep) []cmdStep {
	steps := append([]cmdStep{{"go", []string{"build", "./..."}}}, extraBuilds...)
	if runVet && vettool != "" {
		steps = append(steps, cmdStep{"go", []string{"vet", "-vettool=" + vettool, "./..."}})
		if vetE2E {
			steps = append(steps, cmdStep{"go", []string{"vet", "-tags=e2e", "-vettool=" + vettool, "./cmd/..."}})
		}
	}
	if runLint {
		steps = append(steps, cmdStep{"golangci-lint", golangciLintArgs})
	}
	return steps
}

func (r *verifyRunner) runDSTStage() error {
	if !hasMatchingFiles(filepath.Join(r.repoRoot, "core", "internal", "pool"), "_test.go") {
		fmt.Println("[verify] skip dst: core/internal/pool 尚无 DST 测试")
		return nil
	}
	base := goTestArgs(r.opts.verbose, "./...")
	fmt.Printf("[verify] === Stage: dst (GOWORK=off, XOPS_DST_SEEDS=%s) ===\n", r.opts.dstSeeds)
	return runCmd(filepath.Join(r.repoRoot, "core"), buildEnv(true, "XOPS_DST_SEEDS="+r.opts.dstSeeds), "go", slices.Insert(base, len(base)-1, "-run", "^TestDST_")...)
}

func (r *verifyRunner) runFormalStage() error {
	tlaDir := filepath.Join(r.repoRoot, "specs", "tla")
	auditScript := filepath.Join(tlaDir, "audit_spec.py")
	if !pathExists(auditScript) {
		fmt.Println("[verify] skip formal: specs/tla/audit_spec.py 尚不存在")
		return nil
	}
	fmt.Println("[verify] === Stage: formal (TLA+ static audit, manifest gate & TLC verification) ===")
	env := buildEnv(false)
	if err := runCmd(r.repoRoot, env, "python3", "-m", "unittest", "discover", "-s", "specs/tla", "-p", "test_*.py", "-v"); err != nil {
		return err
	}
	if err := runCmd(r.repoRoot, env, "python3", "./specs/tla/audit_spec.py"); err != nil {
		return err
	}
	tlaJar := resolveTLA2ToolsJar(r.opts.tlaJar)
	if tlaJar == "" {
		if r.opts.reqTLC {
			return errors.New("未找到 tla2tools.jar（请设置 TLA2TOOLS_JAR 或 --tla-jar，或放置到 ~/.cache/tlaplus/tla2tools.jar）")
		}
		fmt.Println("[verify] WARN: 未找到 tla2tools.jar，跳过 TLC 运行（加 --require-tlc 可设为强门禁）；静态审计与单元测试已通过")
		return nil
	}
	args := []string{"./specs/tla/check.sh", "--with-hazards", "--skip-audit"}
	for _, mod := range r.opts.formalModules {
		args = append(args, "--module", mod)
	}
	return runCmd(r.repoRoot, buildEnv(false, "TLA2TOOLS_JAR="+tlaJar), "bash", args...)
}

func resolveTLA2ToolsJar(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		if pathExists(s) {
			return s
		}
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".cache", "tlaplus", "tla2tools.jar")
		if pathExists(cand) {
			return cand
		}
	}
	return ""
}

func goTestArgs(verbose bool, pkg string) []string {
	return goTestWithTagsArgs(verbose, "", pkg)
}

func goTestWithTagsArgs(verbose bool, tags, pkg string) []string {
	args := []string{"test"}
	if tags != "" {
		args = append(args, "-tags="+tags)
	}
	if verbose {
		args = append(args, "-v")
	}
	return append(args, "-race", "-shuffle=on", "-count=1", pkg)
}

func vettoolPath(repoRoot string) string {
	return filepath.Join(repoRoot, "bin", exeName(runtime.GOOS, "xopsvet"))
}

func exeName(goos, base string) string {
	if goos == "windows" {
		return base + ".exe"
	}
	return base
}

func withTempDir(pattern string, fn func(string) error) error {
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return fmt.Errorf("创建临时输出目录失败: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	return fn(dir)
}

func buildEnv(goworkOff bool, extra ...string) []string {
	return buildEnvFrom(os.Environ(), goworkOff, extra...)
}

func buildEnvFrom(base []string, goworkOff bool, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra)+1)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strings.EqualFold(k, "GOWORK") || slices.ContainsFunc(extra, func(e string) bool { ek, _, ok := strings.Cut(e, "="); return ok && strings.EqualFold(ek, k) }) {
			continue
		}
		out = append(out, kv)
	}
	if goworkOff {
		out = append(out, "GOWORK=off")
	}
	return append(out, extra...)
}

func runSteps(dir string, env []string, steps []cmdStep) error {
	for _, s := range steps {
		if err := runCmd(dir, env, s.name, s.args...); err != nil {
			return err
		}
	}
	return nil
}

func runCmd(dir string, env []string, name string, args ...string) error {
	fmt.Printf("[verify] (%s) %s %s\n", filepath.ToSlash(dir), name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, os.Stdout, os.Stderr
	return cmd.Run()
}

func captureCmd(dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func rootBinaryTargets(root string) []string {
	var targets []string
	for _, pkg := range []string{"./cmd/xops", "./cmd/xops-migrate"} {
		if hasGoFiles(filepath.Join(root, pkgDirRel(pkg))) {
			targets = append(targets, pkg)
		}
	}
	return targets
}

func binaryBuildSteps(outDir, goos string, targets []string) []cmdStep {
	if outDir == "" {
		return nil
	}
	steps := make([]cmdStep, 0, len(targets))
	for _, pkg := range targets {
		steps = append(steps, cmdStep{"go", []string{"build", "-o", filepath.Join(outDir, exeName(goos, filepath.Base(pkgDirRel(pkg)))), pkg}})
	}
	return steps
}

func hasRootGoFiles(root string) bool {
	return len(rootBinaryTargets(root)) > 0 || hasGoFiles(filepath.Join(root, "internal"))
}
func hasGoFiles(dir string) bool { return hasMatchingFiles(dir, ".go") }
func pathExists(p string) bool   { _, err := os.Stat(p); return err == nil }

func hasMatchingFiles(dir, suffix string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), suffix) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func runInternalSelfTest(repoRoot string) error {
	rEnv := buildEnvFrom([]string{"PATH=/usr/bin", "GOWORK=off"}, false)
	cEnv := buildEnvFrom([]string{"PATH=/usr/bin", "gowork=/tmp/go.work"}, true, "GOOS=windows", "CGO_ENABLED=0")
	_, exErr := parseOptions([]string{"--stage=all", "extra-arg"})
	emOpt, emErr := parseOptions([]string{"--dst-seeds="})
	e2eOpt, e2eErr := parseOptions([]string{"--stage=e2e"})
	fmOpt, fmErr := parseOptions([]string{"--stage=formal", "--require-tlc", "--formal-module=DualActor,MCPElicitation,DualActor"})
	_, badFmErr := parseOptions([]string{"--stage=formal", "--formal-module=DualActor,"})
	fbOpt, fbErr := parseOptions([]string{"--stage=cross", "--cross-os=freebsd"})
	dmOpt, dmErr := parseOptions([]string{"--cross-os=darwin, freebsd, darwin"})
	_, badOS := parseOptions([]string{"--cross-os=plan9"})
	_, emptyOS := parseOptions([]string{"--cross-os="})
	_, trailingOS := parseOptions([]string{"--cross-os=windows,"})
	_, _, trErr := resolveAllStagePkgs(repoRoot, "../outside")
	c1, r1, e1 := resolveAllStagePkgs(repoRoot, "./core/conc/...")
	c2, r2, e2 := resolveAllStagePkgs(repoRoot, "conc")
	c3, r3, e3 := resolveAllStagePkgs(repoRoot, "./cmd/xops-migrate")
	winBins := binaryBuildSteps("/tmp/out", "windows", []string{"./cmd/xops", "./cmd/xops-migrate"})
	xsFull, xsNoLint, xsBuildOnly := crossTargetSteps("/tmp/xopsvet", true, true, true, winBins), crossTargetSteps("/tmp/xopsvet", true, false, false, nil), crossTargetSteps("/tmp/xopsvet", false, false, false, nil)
	pm, pv := parseGoModHeader("module github.com/wentf9/xops-cli/core\n\ngo 1.27.4\n")
	for i, ok := range []bool{
		pm == "github.com/wentf9/xops-cli/core" && pv == "1.27.4",
		!hasReplaceDirective([]byte("module m\n// replace a => b\n")) &&
			hasReplaceDirective([]byte("module m\nreplace a => ./a\n")) &&
			hasReplaceDirective([]byte("module m\n\treplace (\n\t\ta => ./a\n\t)\n")),
		!slices.ContainsFunc(rEnv, func(kv string) bool { k, _, _ := strings.Cut(kv, "="); return strings.EqualFold(k, "GOWORK") }),
		slices.Contains(cEnv, "GOWORK=off") && slices.Contains(cEnv, "CGO_ENABLED=0"),
		exErr != nil, emErr == nil && emOpt.dstSeeds == "10000" && slices.Equal(emOpt.crossOS, []string{"windows", "darwin", "freebsd"}),
		e2eErr == nil && e2eOpt.stage == "e2e" && resolveE2EStagePkg("./...") == "./cmd/..." && resolveE2EStagePkg("./cmd/xops") == "./cmd/xops",
		fmErr == nil && fmOpt.stage == "formal" && fmOpt.reqTLC && slices.Equal(fmOpt.formalModules, []string{"DualActor", "MCPElicitation"}),
		badFmErr != nil,
		slices.Equal(goTestWithTagsArgs(false, "e2e", "./cmd/..."), []string{"test", "-tags=e2e", "-race", "-shuffle=on", "-count=1", "./cmd/..."}),
		fbErr == nil && slices.Equal(fbOpt.crossOS, []string{"freebsd"}),
		dmErr == nil && slices.Equal(dmOpt.crossOS, []string{"darwin", "freebsd"}),
		badOS != nil && emptyOS != nil && trailingOS != nil, trErr != nil,
		e1 == nil && c1 == "./conc/..." && r1 == "", e2 == nil && c2 == "./conc" && r2 == "",
		e3 == nil && c3 == "" && r3 == "./cmd/xops-migrate" && slices.Equal(rootBinaryTargets(repoRoot), []string{"./cmd/xops", "./cmd/xops-migrate"}),
		len(winBins) == 2 &&
			slices.Equal(winBins[0].args, []string{"build", "-o", filepath.Join("/tmp/out", "xops.exe"), "./cmd/xops"}) &&
			slices.Equal(winBins[1].args, []string{"build", "-o", filepath.Join("/tmp/out", "xops-migrate.exe"), "./cmd/xops-migrate"}),
		len(xsFull) == 6 &&
			slices.Equal(xsFull[3].args, []string{"vet", "-vettool=/tmp/xopsvet", "./..."}) &&
			slices.Equal(xsFull[4].args, []string{"vet", "-tags=e2e", "-vettool=/tmp/xopsvet", "./cmd/..."}) &&
			xsFull[5].name == "golangci-lint",
		len(xsNoLint) == 2 && slices.Equal(xsNoLint[1].args, []string{"vet", "-vettool=/tmp/xopsvet", "./..."}),
		len(xsBuildOnly) == 1 && slices.Equal(xsBuildOnly[0].args, []string{"build", "./..."}),
	} {
		if !ok {
			return fmt.Errorf("内部自检 #%d 失败", i+1)
		}
	}
	return nil
}
