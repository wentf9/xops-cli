package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultAuditReadMaxBytes    int64 = 64 << 20
	defaultOperatorReadMaxBytes int64 = 16 << 20
	auditFileNameDefault              = "audit.jsonl"
)

// runTUISubEntry 装配完整 CLI 运行期并启动 Bubble Tea v2 实时工作台，支持按大写 L 热同步交互提示语种，退出时严格逆序停机。
func runTUISubEntry(
	ctx context.Context,
	req cli.TUIStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, req.InitOptions, runtimeModeCLI, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return tui.Run(ctx, tui.Config{
		Engine:               rt.engine,
		Input:                req.Stdin,
		Output:               req.Stdout,
		Environment:          envMapToSlice(rt.env),
		DisableAltScreen:     req.NoAltScreen,
		DisableSignalHandler: true,
		InitialTarget:        req.InitialNode,
		MetricsInterval:      req.RefreshInterval,
		Catalog:              catalog,
		Locale:               initLocale,
		OnLocaleChange:       buildTUILocaleSync(catalog, rt.interaction),
		OnTakeover:           buildTUITakeover(rt.engine, req.Stdin, req.Stdout, req.Stderr),
	})
}

// buildTUILocaleSync 构造 TUI 按大写 L 切换界面语言时同步更新宿主交互适配器 Localizer 的回调，
// 确保后续按 Enter 触发 SSH OnTakeover 时的主机密钥与口令提示即时切换语种。
func buildTUILocaleSync(catalog *i18n.Catalog, ui *interact.Interaction) func(domi18n.Locale) {
	return func(loc domi18n.Locale) {
		if ui == nil || catalog == nil || !catalog.IsValid() {
			return
		}
		ui.SetLocalizer(catalog.For(loc))
	}
}

// buildTUITakeover 构造 TUI 终端接管回调：调用 Engine.InteractiveSSH 启动交互式远端 Shell，
// 并对封闭和类型 ExecutionOutcome 执行穷尽失败关闭判定，避免将空命令误送入 Exec 触发 ErrInvalidRequest。
func buildTUITakeover(eng *engine.Engine, stdin io.Reader, stdout, stderr io.Writer) tui.TakeoverFunc {
	return func(tCtx context.Context, tReq tui.TakeoverRequest) error {
		target := strings.TrimSpace(tReq.TargetSpec)
		if target == "" {
			target = strings.TrimSpace(tReq.NodeID)
		}
		out, sshErr := eng.InteractiveSSH(tCtx, engine.InteractiveSSHRequest{
			TargetSpec: target,
			Stdin:      stdin,
			Stdout:     stdout,
			Stderr:     stderr,
			RequestTTY: engine.RequestTTYAuto,
		})
		if sshErr != nil {
			return sshErr
		}
		return checkTakeoverOutcome(out)
	}
}

func checkTakeoverOutcome(out execution.ExecutionOutcome) error {
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return nil
	case *execution.OutcomeNotStarted:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return i18n.E(
			i18n.KeyCmdTakeoverNotStarted,
			i18n.BoundStr("phase", v.Phase().String()),
			i18n.BoundStr("code", v.Code()),
			i18n.BoundStr("reason", v.Reason()),
		)
	case *execution.OutcomeUnknown:
		if !v.IsValid() {
			return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
		}
		return i18n.E(
			i18n.KeyCmdTakeoverOutcomeUnknown,
			i18n.BoundStr("phase", v.Phase().String()),
			i18n.BoundStr("code", v.Code()),
			i18n.BoundStr("reason", v.Reason()),
		)
	default:
		return i18n.E(i18n.KeyCmdTakeoverInvalidOutcome)
	}
}

// runSFTPShellSubEntry 装配完整 CLI 运行期与基于 ScopedRootFS 的本机目录适配器，并注入生效 Localizer 启动交互式 SFTP Shell。
func runSFTPShellSubEntry(
	ctx context.Context,
	req cli.SFTPShellStartRequest,
	catalog *i18n.Catalog,
	defaultLocale domi18n.Locale,
) (retErr error) {
	initLocale := effectiveLocale(req.Locale, effectiveLocale(req.InitOptions.Locale, defaultLocale))
	loc := resolveLocalizer(catalog, initLocale, defaultLocale)
	rt, err := wireRuntimeWithLocalizer(ctx, req.InitOptions, runtimeModeCLI, req.Stdin, req.Stdout, loc)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	var initRemote algebraic.Option[pathalg.RemotePath]
	if trimmed := strings.TrimSpace(req.InitialDir); trimmed != "" {
		rp, pErr := pathalg.ParseRemotePath(trimmed)
		if pErr != nil {
			return i18n.Wrap(pErr, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetInitialRemoteDir)), i18n.BoundStr("path", req.InitialDir))
		}
		initRemote = algebraic.Some(rp)
	}
	var initLocal algebraic.Option[pathalg.LocalDir]
	if wd, wdErr := resolveWorkDir(); wdErr == nil && wd.IsValid() {
		initLocal = algebraic.Some(wd)
	}

	return sftpshell.Run(ctx, sftpshell.Config{
		Engine:           rt.engine,
		TargetSpec:       req.TargetSpec,
		CLIOptions:       req.CLIOptions,
		Stdin:            req.Stdin,
		Stdout:           req.Stdout,
		Stderr:           req.Stderr,
		InitialRemoteDir: initRemote,
		InitialLocalDir:  initLocal,
		LocalFS:          newScopedLocalFSAdapter(rt.scopedFS),
		SymlinkPolicy:    pathalg.SymlinkFollowOperatorSource,
		ShowProgress:     true,
		Localizer:        loc,
	})
}

// runMCPSubEntry 装配零 OperatorReadFS 且强制只读 Vault 的严格 MCP 运行期，
// 按「CLI > config.yaml mcp > 默认值」合并启动选项、执行沙箱互斥校验与零白名单 Bearer Token 核验器装配，
// 并严格保证 MCPServer.Close -> Engine.Close -> verifier.Wipe() -> Vault -> Store -> Audit -> Sys 逆序停机。
func runMCPSubEntry(ctx context.Context, req cli.MCPStartRequest, buildInfo cli.BuildInfo) (retErr error) {
	rt, err := wireRuntime(ctx, req.InitOptions, runtimeModeMCP, req.Stdin, req.Stdout)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	launch, err := prepareMCPLaunch(rt, req, buildInfo)
	if err != nil {
		return err
	}
	if launch.verifier != nil {
		v := launch.verifier
		rt.shutdown.AddBefore("engine", "mcp_token_verifier", func(context.Context) error {
			v.Wipe()
			return nil
		})
	}

	return mcpcmd.Run(ctx, mcpcmd.Config{
		Engine:          rt.engine,
		ServerConfig:    launch.serverCfg,
		Transport:       launch.transport,
		ListenAddr:      launch.listenAddr,
		ShutdownTimeout: launch.shutTimeout,
		Stdin:           req.Stdin,
		Stdout:          req.Stdout,
		Stderr:          req.Stderr,
	})
}

// runMuxDaemonSubEntry 装配完整 CLI 运行期并启动受 Nursery 监督的 ControlMaster/ControlPersist 守护进程。
// 后台守护进程无交互标准输入，因此传入空 Reader；若策略要求 ControlMaster=ask/autoask 将自动失败关闭。
func runMuxDaemonSubEntry(ctx context.Context, req cli.MuxDaemonStartRequest) (retErr error) {
	rt, err := wireRuntime(ctx, req.InitOptions, runtimeModeCLI, strings.NewReader(""), req.Stdout)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     rt.engine,
		TargetSpec: req.TargetSpec,
		CLIOptions: req.CLIOptions,
		SocketPath: req.SocketPath,
		Forwards:   req.Forwards,
		Stdout:     req.Stdout,
		Stderr:     req.Stderr,
	})
}

// readAuditLogHook 经 ScopedRootFS + 共享旁路锁只读检索本地 audit.jsonl，支持条件过滤与分页/尾部裁剪。
func readAuditLogHook(ctx context.Context, req cli.AuditQueryRequest) (cli.AuditQueryResult, error) {
	if ctx == nil {
		return cli.AuditQueryResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.AuditQueryResult{}, err
	}
	scopedFS := osfs.NewScopedRootFS()
	env := newHomeAwareEnv(sys.NewSystemEnv())
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	auditRoot, auditDest, err := resolveAuditReadTarget(ctx, scopedFS, stateDir, homeDir)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	return readAndFilterAuditLog(ctx, scopedFS, auditRoot, auditDest, req)
}

func resolveAuditReadTarget(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	stateDir, homeDir pathalg.LocalDir,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  stateDir,
	})
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	auditRoot, auditFileOpt, err := resolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	if dest, ok := auditFileOpt.Get(); ok {
		return auditRoot, dest, nil
	}
	defDest, err := pathalg.ParseLocalRootedDest(auditFileNameDefault)
	return auditRoot, defDest, err
}

func readAndFilterAuditLog(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	auditRoot pathalg.LocalDir,
	auditDest pathalg.LocalRootedDest,
	req cli.AuditQueryRequest,
) (cli.AuditQueryResult, error) {
	limits, err := ports.NewReadLimits(defaultAuditReadMaxBytes)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	var raw []byte
	readErr := scopedFS.WithRoot(auditRoot, func(root ports.RootHandle) error {
		if _, stErr := root.Lstat(auditDest); stErr != nil {
			return stErr
		}
		return osfs.WithSidecarLock(ctx, root, auditDest, ports.LockShared, 0o600, func(ports.LockedFile) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(auditDest, limits)
			return rErr
		})
	})
	if errors.Is(readErr, ports.ErrNotFound) {
		return cli.AuditQueryResult{}, nil
	}
	if readErr != nil {
		return cli.AuditQueryResult{}, i18n.Wrap(readErr, i18n.KeyCmdAuditReadFailed)
	}
	return filterAuditRecords(raw, req)
}

func filterAuditRecords(raw []byte, req cli.AuditQueryRequest) (cli.AuditQueryResult, error) {
	var matched []cli.AuditRecordView
	lineNo := 0
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		lineNo++
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var entry ports.AuditEntry
		if err := jsonv2.Unmarshal(trimmed, &entry); err != nil {
			return cli.AuditQueryResult{}, i18n.Wrap(err, i18n.KeyCmdAuditLineInvalid, i18n.Int("line", lineNo))
		}
		if matchesAuditFilter(entry, req) {
			matched = append(matched, auditEntryToView(entry))
		}
	}
	total := len(matched)
	truncated := false
	if req.Limit > 0 && len(matched) > req.Limit {
		truncated = true
		if req.Tail {
			matched = matched[len(matched)-req.Limit:]
		} else {
			matched = matched[:req.Limit]
		}
	}
	return cli.AuditQueryResult{
		TotalMatched: total,
		Truncated:    truncated,
		Entries:      matched,
	}, nil
}

func matchesAuditFilter(entry ports.AuditEntry, req cli.AuditQueryRequest) bool {
	if p := strings.TrimSpace(req.Phase); p != "" && !strings.EqualFold(entry.Phase().String(), p) {
		return false
	}
	if o := strings.TrimSpace(req.Outcome); o != "" && !strings.EqualFold(entry.Outcome().String(), o) {
		return false
	}
	if opID, ok := req.OperationID.Get(); ok && !entry.OperationID().Equal(opID) {
		return false
	}
	if traceID, ok := req.TraceID.Get(); ok && !entry.TraceID().Equal(traceID) {
		return false
	}
	if node := strings.TrimSpace(req.NodeID); node != "" && !strings.EqualFold(entry.Binding().NodeID(), node) {
		return false
	}
	return true
}

func auditEntryToView(entry ports.AuditEntry) cli.AuditRecordView {
	b := entry.Binding()
	return cli.AuditRecordView{
		ProcessID:   entry.ProcessID().String(),
		TraceID:     entry.TraceID(),
		OperationID: entry.OperationID(),
		Phase:       entry.Phase().String(),
		Outcome:     entry.Outcome().String(),
		Risk:        entry.Risk(),
		Decision:    entry.Decision(),
		Capability:  b.Capability(),
		Tool:        b.Tool(),
		Action:      b.Action(),
		NodeID:      b.NodeID(),
		Timestamp:   entry.Timestamp(),
		Duration:    entry.Duration(),
		ErrorCode:   entry.ErrorCode(),
		Reason:      entry.Reason(),
	}
}

// readOperatorFileHook 经 ports.OperatorReadFS 有界读取显式操作员本地文件，超限严格返回 engine.ErrLimitExceeded。
func readOperatorFileHook(
	ctx context.Context,
	srcPath pathalg.LocalSourcePath,
	policy pathalg.SymlinkPolicy,
	maxBytes int64,
) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultOperatorReadMaxBytes
	}
	readFS := osfs.NewOperatorReadFS()
	var data []byte
	err := readFS.WithOperatorRead(ctx, srcPath, policy, func(rd ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return i18n.EF(
				engine.ErrLimitExceeded,
				i18n.KeyCmdFileSizeExceedsLimit,
				i18n.BoundStr("path", srcPath.String()),
				i18n.Int64("size", size),
				i18n.Int64("max", maxBytes),
			)
		}
		buf, rErr := io.ReadAll(io.LimitReader(rd, maxBytes+1))
		if rErr != nil {
			return rErr
		}
		if int64(len(buf)) > maxBytes {
			return i18n.EF(
				engine.ErrLimitExceeded,
				i18n.KeyCmdFileTooLarge,
				i18n.BoundStr("path", srcPath.String()),
				i18n.Int64("max", maxBytes),
			)
		}
		data = buf
		return nil
	})
	return data, err
}

// resolveWorkDir 经 filepath.Abs(".") 解析当前本地工作目录（避免直调受 osboundary 封禁的 os.Getwd）。
func resolveWorkDir() (pathalg.LocalDir, error) {
	abs, err := filepath.Abs(".")
	if err != nil {
		return zeroVal[pathalg.LocalDir](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	}
	return pathalg.ParseLocalDir(abs)
}

func envMapToSlice(env ports.EnvPort) []string {
	if env == nil {
		return nil
	}
	m := env.Environ()
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k+"="+m[k])
	}
	return out
}
