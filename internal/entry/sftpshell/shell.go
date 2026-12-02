package sftpshell

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Shell 维护交互式 SFTP 会话的远端/本机工作目录状态、纯 Go 行编辑历史/补全与受控命令执行循环；零值恒未初始化并失败关闭。
//
//xops:opaque
//xops:failclosed
type Shell struct {
	eng              TransferClient
	preTarget        engine.ResolvedTarget
	resolvedTarget   engine.ResolvedTarget
	targetSpec       string
	cliOptions       option.OptionLayer
	privilege        engine.TransferPrivilegeOptions
	stdin            io.Reader
	stdout           io.Writer
	stderr           io.Writer
	rawTerm          RawTerminal
	stderrIsTTY      bool
	historyStore     HistoryStore
	noHistory        bool
	stopOnError      bool
	confirmOverwrite OverwriteConfirmFunc
	customPrompt     string
	initialRemoteDir algebraic.Option[pathalg.RemotePath]
	homeRemoteDir    pathalg.RemotePath
	remoteDir        pathalg.RemotePath
	sandboxRoot      pathalg.LocalDir
	sandboxSub       []string
	localDir         pathalg.LocalDir
	localFS          LocalFS
	scopedLocalOnly  bool
	symlinkPolicy    pathalg.SymlinkPolicy
	interruptCh      <-chan struct{}
	commandTimeout   algebraic.Option[algebraic.Duration]
	streamBuffer     int
	showProgress     bool
	loc              *i18n.Localizer
	hist             *history.Ring
	completer        *complete.Completer
	valid            bool
}

// NewShell 校验依赖配置并构造交互式 SFTP Shell 实例（零网络 I/O，真正初始化在 Run 中进行）。
// 当 cfg.Localizer 为 nil 时自动经纯内存 embed.FS 回退默认英文 Localizer。
func NewShell(cfg Config) (*Shell, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	localDir, err := resolveInitialLocalDir(cfg.InitialLocalDir)
	if err != nil {
		return nil, err
	}
	loc, err := resolveShellLocalizer(cfg.Localizer)
	if err != nil {
		return nil, err
	}
	stdin := cfg.Stdin
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	buf := cfg.StreamBuffer
	if buf <= 0 {
		buf = defaultStreamBuffer
	}
	priv := mergeTransferPrivilege(cfg.Privilege, cfg.SFTPServerPath)
	stopOnErr := cfg.BatchStopOnError || (cfg.RawTerminal != nil && !cfg.RawTerminal.IsTTY())
	return &Shell{
		eng:              cfg.Engine,
		preTarget:        cfg.Target,
		targetSpec:       strings.TrimSpace(cfg.TargetSpec),
		cliOptions:       cfg.CLIOptions,
		privilege:        priv,
		stdin:            stdin,
		stdout:           cfg.Stdout,
		stderr:           cfg.Stderr,
		rawTerm:          cfg.RawTerminal,
		stderrIsTTY:      cfg.StderrIsTTY,
		historyStore:     cfg.HistoryStore,
		noHistory:        cfg.NoHistory,
		stopOnError:      stopOnErr,
		confirmOverwrite: cfg.ConfirmOverwrite,
		customPrompt:     cfg.Prompt,
		initialRemoteDir: cfg.InitialRemoteDir,
		sandboxRoot:      localDir,
		localDir:         localDir,
		localFS:          cfg.LocalFS,
		scopedLocalOnly:  cfg.ScopedLocalOnly,
		symlinkPolicy:    cfg.SymlinkPolicy,
		interruptCh:      cfg.InterruptCh,
		commandTimeout:   cfg.CommandTimeout,
		streamBuffer:     buf,
		showProgress:     cfg.ShowProgress,
		loc:              loc,
		hist:             history.New(history.DefaultMaxLines, nil),
		valid:            true,
	}, nil
}

func resolveInitialLocalDir(opt algebraic.Option[pathalg.LocalDir]) (pathalg.LocalDir, error) {
	if d, ok := opt.Get(); ok {
		return d, nil
	}
	d, err := pathalg.ParseLocalDir(".")
	if err != nil {
		return zeroVal[pathalg.LocalDir](), i18n.WrapS(ErrInvalidConfig, err, i18n.KeySFTPConfigDefaultLocalDir)
	}
	return d, nil
}

func resolveShellLocalizer(loc *i18n.Localizer) (*i18n.Localizer, error) {
	if loc != nil {
		return loc, nil
	}
	def, err := i18n.DefaultLocalizer()
	if err != nil {
		return nil, i18n.WrapS(ErrInvalidConfig, err, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "Localizer"))
	}
	return def, nil
}

func mergeTransferPrivilege(priv engine.TransferPrivilegeOptions, serverPath algebraic.Option[pathalg.RemotePath]) engine.TransferPrivilegeOptions {
	if priv.SFTPServerPath.IsNone() && serverPath.IsSome() {
		priv.SFTPServerPath = serverPath
	}
	return priv
}

// RemoteDir 返回当前远端工作目录（未初始化时返回无效零值）。
func (s *Shell) RemoteDir() pathalg.RemotePath {
	if s == nil || !s.valid {
		return zeroVal[pathalg.RemotePath]()
	}
	return s.remoteDir
}

// LocalDir 返回当前本机工作目录（未初始化时返回无效零值）。
func (s *Shell) LocalDir() pathalg.LocalDir {
	if s == nil || !s.valid {
		return zeroVal[pathalg.LocalDir]()
	}
	return s.localDir
}

// Run 初始化远端目标与起始目录，随后进入交互或批量命令循环；
// 交互模式下每次仅在单行读取期间进入 WithRaw，退场后在 cooked 模式派发命令，退出时自动落盘历史（--no-history 除外）。
func (s *Shell) Run(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.initSession(ctx); err != nil {
		return err
	}
	s.initCompleter()
	if s.isInteractiveTTY() {
		s.loadHistory(ctx)
		defer s.saveHistory(ctx)
		return s.readEvalInteractiveLoop(ctx)
	}
	return s.readEvalBatchLoop(ctx)
}

func (s *Shell) initSession(ctx context.Context) error {
	if !s.preTarget.IsZero() {
		s.resolvedTarget = s.preTarget
	} else {
		res, err := s.eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:              s.targetSpec,
			CLIOptions:          s.cliOptions,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		})
		if err != nil {
			return err
		}
		s.resolvedTarget = res
	}
	startPath, hasInitial := s.initialRemoteDir.Get()
	if !hasInitial {
		var err error
		if startPath, err = pathalg.ParseRemotePath("."); err != nil {
			return err
		}
	}
	realPath, err := s.eng.RealPathRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       startPath,
	})
	if err != nil {
		return err
	}
	if hasInitial {
		st, sErr := s.eng.StatRemoteFile(ctx, engine.RemoteStatRequest{
			RemoteCall:     s.remoteCall(nil),
			Privilege:      s.privilege,
			Path:           realPath,
			FollowSymlinks: true,
		})
		if sErr != nil {
			return sErr
		}
		if !st.IsDir() {
			return i18n.EF(ErrInvalidConfig, i18n.KeySFTPInitialRemoteNotDir,
				i18n.BoundStr("path", realPath.String()),
				i18n.Str("type", st.FileType().String()),
			)
		}
	}
	s.homeRemoteDir = realPath
	s.remoteDir = realPath
	return nil
}

func (s *Shell) isInteractiveTTY() bool {
	return s.rawTerm != nil && s.rawTerm.IsTTY()
}

func (s *Shell) useProgressBar() bool {
	return s.stderrIsTTY
}

// dynamicPrompt 生成经终端安全清洗的交互提示符（默认 sftp:<cwd>> ，支持显式 cfg.Prompt 覆写）。
func (s *Shell) dynamicPrompt() string {
	if s.customPrompt != "" {
		return lineedit.SanitizeDisplay(s.customPrompt)
	}
	if s.remoteDir.IsValid() {
		return "sftp:" + lineedit.SanitizeDisplay(s.remoteDir.String()) + "> "
	}
	return defaultPrompt
}

func (s *Shell) remoteCall(stream *events.OperationStream) engine.RemoteCall {
	if s.resolvedTarget.IsValid() {
		return engine.RemoteCall{
			TargetInput: engine.TargetInput{Target: s.resolvedTarget},
			CallOptions: engine.CallOptions{OperationStream: stream},
		}
	}
	return engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:          s.targetSpec,
			CLIOptions:          s.cliOptions,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		},
		CallOptions: engine.CallOptions{OperationStream: stream},
	}
}
