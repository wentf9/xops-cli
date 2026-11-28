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
	deps      cliDeps
	stdin     io.Reader
	stdout    io.Writer
	stderr    io.Writer
	env       ports.EnvPort
	catalog   *i18n.Catalog
	loc       *i18n.Localizer
	jsonOut   bool
	buildInfo buildInfo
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
		deps:      deps,
		stdin:     stdin,
		stdout:    stdout,
		stderr:    stderr,
		env:       env,
		catalog:   catalog,
		loc:       catalog.For(effLocale),
		jsonOut:   pre.jsonOut,
		buildInfo: bInfo,
	}
	if preErr != nil {
		return rt.fail(exitUsage, pre.jsonOut, preErr)
	}
	return rt.dispatch(ctx, args)
}

func (rt *cliRuntime) dispatch(ctx context.Context, args []string) int {
	gFlags, cmd, rest, err := parseGlobalArgs(args)
	if err != nil {
		return rt.fail(exitUsage, rt.jsonOut || gFlags.jsonOut, err)
	}
	if gFlags.jsonOut {
		rt.jsonOut = true
	}
	if gFlags.showHelp || cmd == "" {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	if gFlags.showVersion {
		return rt.runVersion(nil)
	}
	return rt.dispatchSubcommand(ctx, cmd, rest)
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
		return rt.fail(exitUsage, rt.jsonOut, err)
	}
	if flags.showHelp {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpVersion))
		return exitOK
	}
	jsonOut := rt.effectiveJSON(flags.jsonOut, flags.jsonExplicit)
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

func (rt *cliRuntime) runHelp(args []string) int {
	if len(args) == 0 {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
		return exitOK
	}
	target := strings.TrimSpace(args[0])
	switch target {
	case "plan":
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpPlan))
	case "apply":
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpApply))
	case "playbook":
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpPlaybook))
	case "version":
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpVersion))
	case "help", "-h", "--help":
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpRoot))
	default:
		return rt.fail(exitUsage, rt.jsonOut, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", target)))
	}
	return exitOK
}

func (rt *cliRuntime) effectiveJSON(localVal, explicit bool) bool {
	if explicit {
		return localVal
	}
	return rt.jsonOut || localVal
}

func (rt *cliRuntime) fail(code int, jsonOut bool, err error) int {
	if jsonOut {
		payload := cliErrorJSON{
			OK:        false,
			ErrorCode: classifyCLIErrorCode(err),
			Message:   err.Error(),
		}
		if wErr := writeCanonicalJSON(rt.stdout, payload); wErr != nil {
			_, _ = fmt.Fprintf(rt.stderr, "xops-migrate: %s\n", rt.loc.RenderError(err))
		}
		return code
	}
	_, _ = fmt.Fprintf(rt.stderr, "xops-migrate: %s\n", rt.loc.RenderError(err))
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
