package sftpshell

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type shellDirSnapshot struct {
	remoteDir  pathalg.RemotePath
	localDir   pathalg.LocalDir
	sandboxSub []string
}

//xops:opaque
//xops:failclosed
type Shell struct {
	eng                         *engine.Engine
	openSession                 SessionOpener
	preSession                  SessionBackend
	sess                        SessionBackend
	ownedSess                   bool
	preTarget                   engine.ResolvedTarget
	targetSpec                  string
	cliOptions                  option.OptionLayer
	privilege                   engine.TransferPrivilegeOptions
	rememberMode                algebraic.Option[engine.RememberPromptedMode]
	rememberAllowNonInteractive bool
	rememberAlias               string
	stdin                       io.Reader
	stdout                      io.Writer
	stderr                      io.Writer
	rawTerm                     RawTerminal
	stdoutIsTTY                 bool
	stderrIsTTY                 bool
	stdoutStyle                 termstyle.Styler
	stderrStyle                 termstyle.Styler
	termDumb                    bool
	suppressEditOut             bool
	bindPromptPause             func(onStart, onEnd func()) (unregister func())
	stderrColsFunc              func() int
	historyStore                HistoryStore
	noHistory                   bool
	stopOnError                 bool
	confirmOverwrite            OverwriteConfirmFunc
	customPrompt                string
	initialRemoteDir            algebraic.Option[pathalg.RemotePath]
	homeRemoteDir               pathalg.RemotePath
	dirMu                       sync.RWMutex
	remoteDir                   pathalg.RemotePath
	sandboxRoot                 pathalg.LocalDir
	sandboxSub                  []string
	localDir                    pathalg.LocalDir
	localFS                     LocalFS
	localShell                  string
	scopedLocalOnly             bool
	symlinkPolicy               pathalg.SymlinkPolicy
	opDefaults                  sftpparse.OpDefaults
	interruptCh                 <-chan struct{}
	disconnectCh                <-chan struct{}
	activeDiscCh                <-chan struct{}
	commandTimeout              algebraic.Option[algebraic.Duration]
	streamBuffer                int
	showProgress                bool
	loc                         *i18n.Localizer
	hist                        *history.Ring
	editSession                 *lineedit.SessionState
	completer                   *complete.Completer
	compWorker                  *complete.Worker
	valid                       bool
}

func NewShell(cfg Config) (*Shell, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	localDir, err := sftpparse.ResolveInitialLocalDir(cfg.InitialLocalDir, ErrInvalidConfig)
	if err != nil {
		return nil, err
	}
	loc, err := sftpparse.ResolveShellLocalizer(cfg.Localizer, ErrInvalidConfig)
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
	priv := sftpparse.MergeTransferPrivilege(cfg.Privilege, cfg.SFTPServerPath)
	stopOnErr := cfg.BatchStopOnError || (cfg.RawTerminal != nil && !cfg.RawTerminal.IsTTY())
	return &Shell{
		eng:                         cfg.Engine,
		openSession:                 cfg.OpenSession,
		preSession:                  cfg.Session,
		preTarget:                   cfg.Target,
		targetSpec:                  strings.TrimSpace(cfg.TargetSpec),
		cliOptions:                  cfg.CLIOptions,
		privilege:                   priv,
		rememberMode:                cfg.RememberMode,
		rememberAllowNonInteractive: cfg.RememberAllowNonInteractive,
		rememberAlias:               strings.TrimSpace(cfg.RememberAlias),
		stdin:                       stdin,
		stdout:                      cfg.Stdout,
		stderr:                      cfg.Stderr,
		rawTerm:                     cfg.RawTerminal,
		stdoutIsTTY:                 cfg.StdoutIsTTY,
		stderrIsTTY:                 cfg.StderrIsTTY,
		stdoutStyle:                 cfg.StdoutStyle,
		stderrStyle:                 cfg.StderrStyle,
		termDumb:                    cfg.TermDumb,
		suppressEditOut:             cfg.SuppressEditOutput,
		bindPromptPause:             cfg.BindPromptPause,
		stderrColsFunc:              cfg.StderrColsFunc,
		historyStore:                cfg.HistoryStore,
		noHistory:                   cfg.NoHistory,
		stopOnError:                 stopOnErr,
		confirmOverwrite:            cfg.ConfirmOverwrite,
		customPrompt:                cfg.Prompt,
		initialRemoteDir:            cfg.InitialRemoteDir,
		sandboxRoot:                 localDir,
		localDir:                    localDir,
		localFS:                     cfg.LocalFS,
		localShell:                  strings.TrimSpace(cfg.LocalShell),
		scopedLocalOnly:             cfg.ScopedLocalOnly,
		symlinkPolicy:               cfg.SymlinkPolicy,
		opDefaults: sftpparse.OpDefaults{
			Force: cfg.DefaultOverwrite == DefaultOverwriteForce, NoClobber: cfg.DefaultOverwrite == DefaultOverwriteNoClobber,
			Concurrency: cfg.DefaultConcurrency, ChunkSize: cfg.DefaultChunkSize,
			Preserve: cfg.DefaultPreserve, Resume: cfg.DefaultResume, Recursive: cfg.DefaultRecursive,
		},
		interruptCh:    cfg.InterruptCh,
		disconnectCh:   cfg.DisconnectCh,
		commandTimeout: cfg.CommandTimeout,
		streamBuffer:   buf,
		showProgress:   cfg.ShowProgress,
		loc:            loc,
		hist:           history.New(history.DefaultMaxLines, nil),
		editSession:    lineedit.NewSessionState(),
		valid:          true,
	}, nil
}

func (s *Shell) RemoteDir() pathalg.RemotePath {
	if s == nil || !s.valid {
		return algebraic.Zero[pathalg.RemotePath]()
	}
	return s.currentRemoteDir()
}

func (s *Shell) LocalDir() pathalg.LocalDir {
	if s == nil || !s.valid {
		return algebraic.Zero[pathalg.LocalDir]()
	}
	return s.currentLocalDir()
}

func (s *Shell) dirSnapshot() shellDirSnapshot {
	s.dirMu.RLock()
	defer s.dirMu.RUnlock()
	return shellDirSnapshot{
		remoteDir:  s.remoteDir,
		localDir:   s.localDir,
		sandboxSub: slices.Clone(s.sandboxSub),
	}
}

func (s *Shell) currentRemoteDir() pathalg.RemotePath {
	s.dirMu.RLock()
	defer s.dirMu.RUnlock()
	return s.remoteDir
}

func (s *Shell) currentSymlinkPolicy() pathalg.SymlinkPolicy {
	s.dirMu.RLock()
	defer s.dirMu.RUnlock()
	return s.symlinkPolicy
}

func (s *Shell) setSymlinkPolicy(p pathalg.SymlinkPolicy) {
	s.dirMu.Lock()
	s.symlinkPolicy = p
	s.dirMu.Unlock()
}

func (s *Shell) currentLocalDir() pathalg.LocalDir {
	s.dirMu.RLock()
	defer s.dirMu.RUnlock()
	return s.localDir
}

func (s *Shell) setRemoteDir(dir pathalg.RemotePath) {
	s.dirMu.Lock()
	s.remoteDir = dir
	s.dirMu.Unlock()
}

func (s *Shell) setLocalDir(dir pathalg.LocalDir, sandboxSub []string) {
	s.dirMu.Lock()
	s.localDir = dir
	if s.scopedLocalOnly {
		s.sandboxSub = slices.Clone(sandboxSub)
	}
	s.dirMu.Unlock()
}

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
	if err := s.runCancelableByInterrupt(ctx, s.initSession); err != nil {
		return err
	}
	defer s.closeOwnedSession(ctx)
	s.initCompleter()
	if s.isInteractiveTTY() {
		if err := s.runCancelableByInterrupt(ctx, s.loadHistory); err != nil {
			return err
		}
		defer s.flushPendingHistory(ctx)
		return s.runInteractiveWithSession(ctx)
	}
	return s.runBatchWithSession(ctx)
}

func (s *Shell) runInteractiveWithSession(ctx context.Context) error {
	return conc.RunScoped(ctx, func(loopCtx context.Context, n *conc.Nursery) error {
		if err := s.wireActiveDisconnect(n); err != nil {
			return err
		}
		if err := n.Go(s.compWorker.Run); err != nil {
			return err
		}
		return s.readEvalInteractiveLoop(loopCtx)
	})
}

func (s *Shell) runBatchWithSession(ctx context.Context) error {
	return conc.RunScoped(ctx, func(loopCtx context.Context, n *conc.Nursery) error {
		if err := s.wireActiveDisconnect(n); err != nil {
			return err
		}
		return s.readEvalBatchLoop(loopCtx)
	})
}

func (s *Shell) wireActiveDisconnect(n *conc.Nursery) error {
	ch, err := sftpxfer.WireDisconnectChannel(n, s.sess.Disconnected(), s.disconnectCh)
	if err != nil {
		return err
	}
	s.activeDiscCh = ch
	return nil
}

func (s *Shell) initSession(ctx context.Context) error {
	sess, owned, err := s.openBackendSession(ctx)
	if err != nil {
		return err
	}
	s.sess = sess
	s.ownedSess = owned
	if err := s.initInitialRemoteDir(ctx); err != nil {
		s.closeOwnedSession(ctx)
		return err
	}
	return nil
}

func (s *Shell) openBackendSession(ctx context.Context) (SessionBackend, bool, error) {
	if s.preSession != nil {
		return s.preSession, false, nil
	}
	req := engine.OpenSFTPSessionRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: s.openTargetInput(),
			CallOptions: engine.CallOptions{
				RememberMode:                s.rememberMode,
				RememberAllowNonInteractive: s.rememberAllowNonInteractive,
				RememberAlias:               s.rememberAlias,
			},
		},
		Privilege:   s.privilege,
		ExplicitCLI: true,
	}
	if s.openSession != nil {
		sess, err := s.openSession(ctx, req)
		if err != nil {
			return nil, false, err
		}
		if sess == nil {
			return nil, false, i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "OpenSession"))
		}
		return sess, true, nil
	}
	sess, err := s.eng.Transfer().OpenSFTPSession(ctx, req)
	if err != nil {
		return nil, false, err
	}
	return sess, true, nil
}

func (s *Shell) openTargetInput() engine.TargetInput {
	if !s.preTarget.IsZero() {
		return engine.TargetInput{Target: s.preTarget}
	}
	return engine.TargetInput{
		TargetSpec:      s.targetSpec,
		CLIOptions:      s.cliOptions,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}
}

func (s *Shell) initInitialRemoteDir(ctx context.Context) error {
	realPath, err := sftpxfer.ResolveInitialRemoteDir(ctx, s.initialRemoteDir, s.sess.RealPath, s.sess.Stat, ErrInvalidConfig)
	if err != nil {
		return err
	}
	s.homeRemoteDir = realPath
	s.setRemoteDir(realPath)
	return nil
}

func (s *Shell) closeOwnedSession(ctx context.Context) {
	if !s.ownedSess || s.sess == nil {
		return
	}
	s.ownedSess = false
	_ = s.sess.Close(context.WithoutCancel(ctx))
}

func (s *Shell) isInteractiveTTY() bool {
	return s.rawTerm != nil && s.rawTerm.IsTTY()
}

func (s *Shell) editStyle() termstyle.Styler {
	if !s.stdoutIsTTY && s.stderrIsTTY {
		return s.stderrStyle
	}
	return s.stdoutStyle
}

func (s *Shell) queryTermCols() int {
	if s.rawTerm != nil {
		if sizer, ok := s.rawTerm.(rawTerminalSizer); ok {
			if cols, _, ok := sizer.Size(); ok && cols > 0 {
				return cols
			}
		}
	}
	return 80
}

func (s *Shell) queryProgressCols() int {
	if s.stderrColsFunc != nil {
		if cols := s.stderrColsFunc(); cols > 0 {
			return cols
		}
	}
	return s.queryTermCols()
}

func (s *Shell) activeDisconnectCh() <-chan struct{} {
	if s.activeDiscCh != nil {
		return s.activeDiscCh
	}
	return s.disconnectCh
}

func (s *Shell) isDisconnected() bool {
	return sftpxfer.IsChannelClosed(s.activeDisconnectCh())
}

func (s *Shell) disconnectError(cmdErr error) error {
	var sessErr error
	if s.sess != nil {
		sessErr = s.sess.DisconnectErr()
	}
	return sftpxfer.FormatDisconnectError(sessErr, cmdErr, ErrDisconnected)
}

func (s *Shell) dynamicPrompt() string {
	return sftpxfer.FormatDynamicPrompt(s.customPrompt, s.currentRemoteDir(), defaultPrompt)
}
