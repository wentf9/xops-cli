// Command xops-migrate 是 XOps v2 的独立第二迁移二进制入口（ADR-018 / LayerCmdMigrate）。
//
// 核心工程与安全不变量：
//   - 全包 0 init()、0 全局可变单例、0 外部第三方生产依赖、0 行内告警抑制指令；
//   - 构建元信息仅通过满足 noimplicit 六重门控的只读 //xops:buildvar 变量接收链接期
//     -X 'main.buildVersion/buildCommit/buildTime' 注入，并转换为显式值结构体 buildInfo；
//   - 语种探测优先级与 cmd/xops 100% 一致：--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS locale > en；
//   - `--help` / `help` / `version` 路径 100% 纯内存执行，零触盘、零 os/exec；
//   - 所有旧配置、旧凭据库与目标文件读写均经 ports.ScopedRootFS / core/osfs 完成，严守零修改旧资产与密钥材料隔离。
package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

const (
	exitOK      = 0
	exitGeneral = 1
	exitUsage   = 2
)

// errCLIUsage 为命令行参数解析失败的不可变哨兵错误（绑定根模块既有 KeyMigrateCLIUsage）。
var errCLIUsage = i18n.Sentinel(i18n.KeyMigrateCLIUsage)

// cliDeps 封装 cmd/xops-migrate 的全部显式可注入运行期依赖（零全局状态、零 SecretBox 持仓）。
type cliDeps struct {
	Stdin                    io.Reader
	Stdout                   io.Writer
	Stderr                   io.Writer
	IsTTY                    *bool
	Env                      ports.EnvPort
	ScopedFS                 ports.ScopedRootFS
	Entropy                  ports.Entropy
	Clock                    ports.Clock
	Process                  ports.ProcessPort
	Interaction              ports.InteractionPort
	Prompter                 wizard.Prompter
	BuildInfo                *buildInfo
	WorkDir                  pathalg.LocalDir
	LegacyKeychainReader     legacyvault.LegacyKeychainReader
	MacOSProber              legacyvault.MacOSLegacySlotProber
	TargetVaultOpener        apply.TargetVaultOpener
	LegacyPassphraseProvider apply.PassphraseProvider
	TargetPassphraseProvider apply.PassphraseProvider
}

type cliRuntime struct {
	deps          cliDeps
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	env           ports.EnvPort
	catalog       *i18n.Catalog
	defaultLocale domi18n.Locale
	loc           *i18n.Localizer
	jsonOut       bool
	preJSON       algebraic.Option[bool]
	buildInfo     buildInfo
}

type cliErrorJSON struct {
	OK        bool   `json:"ok"`
	ErrorCode string `json:"error_code"`
	Message   string `json:"message"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], cliDeps{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}

// runCLI 是 xops-migrate 的结构化无全局状态入口，供 main() 与端到端回归测试直接驱动。
func runCLI(ctx context.Context, args []string, deps cliDeps) int {
	if ctx == nil {
		ctx = context.Background()
	}
	stdin, stdout, stderr := normalizeStreams(deps)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "xops-migrate: %v\n", err)
		return exitGeneral
	}
	env := resolveEnvPort(deps.Env)
	defaultLocale := sys.DetectLocale(env)
	bInfo := resolveInjectedBuildInfo(deps.BuildInfo)

	pre, preErr := scanPreFlags(args)
	effLocale := defaultLocale
	if locOpt, ok := pre.locale.Get(); ok && locOpt.IsValid() {
		effLocale = locOpt
	}
	rt := &cliRuntime{
		deps:          deps,
		stdin:         stdin,
		stdout:        stdout,
		stderr:        stderr,
		env:           env,
		catalog:       catalog,
		defaultLocale: defaultLocale,
		loc:           catalog.For(effLocale),
		jsonOut:       pre.jsonOut,
		preJSON:       pre.jsonExplicit,
		buildInfo:     bInfo,
	}
	if preErr != nil {
		return rt.fail(exitUsage, pre.jsonOut, preErr)
	}
	return rt.dispatch(ctx, args)
}

func (rt *cliRuntime) dispatch(ctx context.Context, args []string) int {
	gFlags, cmd, rest, err := parseGlobalArgs(args)
	if err != nil {
		return rt.failSubParseError(preScanGlobal, args, gFlags.common, err)
	}
	// 仅在预扫描未显式锁定 --json 时才采纳全局前缀结果，禁止 gFlags 覆写后置 --json=false（ADR-022 R-M8）。
	if !rt.preJSON.IsSome() && gFlags.common.jsonExplicit {
		rt.jsonOut = gFlags.common.jsonOut
	}
	if gFlags.showHelp {
		return rt.runHelp(rest)
	}
	if gFlags.showVersion {
		return rt.runVersion(rest)
	}
	if cmd == "" {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	if gFlags.hasDash {
		if err := rt.mergePostDashPreScan(cmd, rest); err != nil {
			return rt.fail(exitUsage, rt.jsonOut, err)
		}
	}
	return rt.dispatchSubcommand(ctx, cmd, rest)
}

// mergePostDashPreScan 在根级 `--`（gFlags.hasDash）后执行第二段子命令语法感知预扫描（ADR-022 R-M15）：
// 与阶段 1 按末次覆盖合并 `--json` 与 `--lang`；遇非法 `--lang` 按 R-M9 回退默认语种并返回错误。
func (rt *cliRuntime) mergePostDashPreScan(cmd string, rest []string) error {
	subPre, subErr := scanSubPreFlags(resolvePreScanMode(cmd), rest)
	if v, ok := subPre.jsonExplicit.Get(); ok {
		rt.jsonOut = v
		rt.preJSON = algebraic.Some(v)
	}
	if subErr != nil {
		rt.loc = rt.defaultLocalizer()
		return subErr
	}
	if optLoc, ok := subPre.locale.Get(); ok && optLoc.IsValid() {
		rt.loc = rt.localeWithOverride(algebraic.Some(optLoc))
	}
	return nil
}

func (rt *cliRuntime) dispatchSubcommand(ctx context.Context, cmd string, rest []string) int {
	switch cmd {
	case "plan":
		return rt.runPlan(ctx, rest)
	case "apply":
		return rt.runApply(ctx, rest)
	case "playbook":
		return rt.runPlaybook(ctx, rest)
	case "version":
		return rt.runVersion(rest)
	case "help":
		return rt.runHelp(rest)
	default:
		return rt.fail(exitUsage, rt.jsonOut, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", cmd)))
	}
}

func (rt *cliRuntime) runVersion(args []string) int {
	flags, err := parseVersionFlags(args)
	if err != nil {
		return rt.failSubParseError(preScanSimple, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanSimple, args, i18n.KeyMigrateCLIHelpVersion)
	}
	rt = rt.withCommonLocale(flags.common.locale)
	jsonOut := rt.effectiveJSON(flags.common)
	if jsonOut {
		if err := writeCanonicalJSON(rt.stdout, newVersionView(rt.buildInfo)); err != nil {
			return rt.fail(exitGeneral, false, err)
		}
		return exitOK
	}
	text := formatVersionLocalized(rt.loc, rt.buildInfo)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	_, _ = io.WriteString(rt.stdout, text)
	return exitOK
}

// runHelp 完整解析 `--lang`/`--json`/`--` 与帮助主题：校验非法 `--lang`、支持后置 `--lang` 末次覆盖并拦截多余主题参数（ADR-022 R-M8）。
func (rt *cliRuntime) runHelp(args []string) int {
	flags, err := parseHelpFlags(args)
	if err != nil {
		return rt.failSubParseError(preScanSimple, args, flags.common, err)
	}
	rt = rt.withCommonLocale(flags.common.locale)
	if len(flags.topics) == 0 {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	jsonErr := rt.effectiveJSON(flags.common)
	if len(flags.topics) > 1 {
		return rt.fail(
			exitUsage,
			jsonErr,
			i18n.EF(errCLIUsage, i18n.KeyCLIHelpTooManyTopics, i18n.BoundStr("args", strings.Join(flags.topics, " "))),
		)
	}
	target := strings.TrimSpace(flags.topics[0])
	text, ok := lookupMigrateHelpText(rt.loc, target)
	if !ok {
		return rt.fail(
			exitUsage,
			jsonErr,
			i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", target)),
		)
	}
	_, _ = io.WriteString(rt.stdout, text)
	return exitOK
}

func lookupMigrateHelpText(loc *i18n.Localizer, target string) (string, bool) {
	switch target {
	case "plan":
		return loc.T(i18n.KeyMigrateCLIHelpPlan), true
	case "apply":
		return loc.T(i18n.KeyMigrateCLIHelpApply), true
	case "playbook":
		return loc.T(i18n.KeyMigrateCLIHelpPlaybook), true
	case "version":
		return loc.T(i18n.KeyMigrateCLIHelpVersion), true
	case "help":
		return loc.T(i18n.KeyMigrateCLIHelpRoot), true
	default:
		return "", false
	}
}

func (rt *cliRuntime) writeSubcommandHelp(mode preScanMode, args []string, helpKey domi18n.MessageID) int {
	pre, err := scanSubPreFlags(mode, args)
	if err != nil {
		return rt.failSubParseError(mode, args, commonFlagVals{}, err)
	}
	_, _ = io.WriteString(rt.stdout, rt.localeWithOverride(pre.locale).T(helpKey))
	return exitOK
}

// withCommonLocale 返回应用子命令级 `--lang` 覆盖后的 cliRuntime 浅拷贝，不修改原接收者（ADR-022 R-M15）。
func (rt *cliRuntime) withCommonLocale(opt algebraic.Option[domi18n.Locale]) *cliRuntime {
	loc, ok := opt.Get()
	if !ok || !loc.IsValid() {
		return rt
	}
	next := *rt
	next.loc = rt.localeWithOverride(algebraic.Some(loc))
	return &next
}

// failSubParseError 统一处理全部子命令解析早退报错（ADR-022 R-M15）：
// 同步求解三态 JSON 输出模式并经无错预扫描同步有效 `--lang` 语种（受 R-M9 保护不泄露被污染前缀语种）。
func (rt *cliRuntime) failSubParseError(mode preScanMode, args []string, local commonFlagVals, err error) int {
	subPre := scanSubPreFlagsBestEffort(mode, args)
	jsonOut := rt.errorJSONWithSubPre(subPre, local)
	loc := rt.localeWithOverride(subPre.locale)
	return rt.failWithLoc(exitUsage, jsonOut, loc, err)
}

func (rt *cliRuntime) defaultLocalizer() *i18n.Localizer {
	if rt.defaultLocale.IsValid() && rt.catalog != nil && rt.catalog.IsValid() {
		return rt.catalog.For(rt.defaultLocale)
	}
	return ensureLocalizer(rt.loc)
}

func (rt *cliRuntime) localeWithOverride(opt algebraic.Option[domi18n.Locale]) *i18n.Localizer {
	if loc, ok := opt.Get(); ok && loc.IsValid() && rt.catalog != nil && rt.catalog.IsValid() {
		return rt.catalog.For(loc)
	}
	return ensureLocalizer(rt.loc)
}

func (rt *cliRuntime) errorJSONWithSubPre(subPre preScanResult, local commonFlagVals) bool {
	if v, ok := rt.preJSON.Get(); ok {
		return v
	}
	if v, ok := subPre.jsonExplicit.Get(); ok {
		return v
	}
	return rt.effectiveJSON(local)
}

func (rt *cliRuntime) effectiveJSON(local commonFlagVals) bool {
	if local.jsonExplicit {
		return local.jsonOut
	}
	return rt.jsonOut || local.jsonOut
}

func (rt *cliRuntime) fail(code int, jsonOut bool, err error) int {
	return rt.failWithLoc(code, jsonOut, rt.loc, err)
}

func (rt *cliRuntime) failWithLoc(code int, jsonOut bool, loc *i18n.Localizer, err error) int {
	effLoc := ensureLocalizer(loc)
	if jsonOut {
		payload := cliErrorJSON{
			OK:        false,
			ErrorCode: classifyCLIErrorCode(err),
			Message:   err.Error(),
		}
		if wErr := writeCanonicalJSON(rt.stdout, payload); wErr != nil {
			_, _ = fmt.Fprintf(rt.stderr, "xops-migrate: %s\n", effLoc.RenderError(err))
		}
		return code
	}
	_, _ = fmt.Fprintf(rt.stderr, "xops-migrate: %s\n", effLoc.RenderError(err))
	return code
}

func classifyCLIErrorCode(err error) string {
	switch {
	case errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported):
		return "legacy_schema_v1_unsupported"
	case errors.Is(err, legacyschema.ErrUnsupportedSchemaVersion):
		return "unsupported_schema_version"
	case errors.Is(err, legacyschema.ErrInvalidLegacyConfig):
		return "invalid_legacy_config"
	case errors.Is(err, legacyschema.ErrInvalidLegacyPlaybook):
		return "invalid_legacy_playbook"
	case errors.Is(err, wizard.ErrNonInteractiveBlocked):
		return "migration_blocked"
	case errors.Is(err, wizard.ErrCanceled), errors.Is(err, ports.ErrInteractionCanceled):
		return "migration_canceled"
	case errors.Is(err, apply.ErrTargetExists):
		return "target_exists"
	case errors.Is(err, apply.ErrPhase1Failed):
		return "phase1_failed"
	case errors.Is(err, apply.ErrPhase2Failed):
		return "phase2_failed"
	case errors.Is(err, apply.ErrDryLoadFailed):
		return "dry_load_failed"
	case errors.Is(err, errCLIUsage):
		return "usage_error"
	case errors.Is(err, ports.ErrNotFound):
		return "not_found"
	default:
		return "migration_error"
	}
}

func writeCanonicalJSON(w io.Writer, v any) error {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw) + 1)
	_, _ = buf.Write(raw)
	_ = buf.WriteByte('\n')
	_, err = w.Write(buf.Bytes())
	return err
}

func normalizeStreams(deps cliDeps) (io.Reader, io.Writer, io.Writer) {
	in := deps.Stdin
	if in == nil {
		in = strings.NewReader("")
	}
	out := deps.Stdout
	if out == nil {
		out = io.Discard
	}
	errOut := deps.Stderr
	if errOut == nil {
		errOut = io.Discard
	}
	return in, out, errOut
}

func resolveInjectedBuildInfo(explicit *buildInfo) buildInfo {
	if explicit != nil {
		return explicit.normalized()
	}
	return currentBuildInfo()
}

func ensureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	if loc != nil && loc.IsValid() {
		return loc
	}
	if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
		return def
	}
	return nil
}

func zeroVal[T any]() (z T) { return z }
