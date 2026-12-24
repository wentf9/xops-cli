package tui

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func Run(ctx context.Context, cfg Config) (retErr error) {
	if ctx == nil {
		return ErrNilContext
	}
	cfg.bindConcreteEngine()
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cat, err := tuiview.ResolveCatalogOrLoad(cfg.Catalog)
	if err != nil {
		return err
	}
	cfg.Catalog = cat
	cfg.Locale = tuiview.ResolveLocale(cfg.Locale)
	guard := tuiview.NewTerminalGuard(cfg.TerminalHooks, ErrTerminalRestore)
	if err := guard.Enter(); err != nil {
		return err
	}
	defer func() {
		if restoreErr := guard.Restore(); restoreErr != nil {
			retErr = errors.Join(retErr, restoreErr)
		}
	}()

	proj, ownsProj, err := resolveProjection(ctx, cfg)
	if err != nil {
		return err
	}
	if ownsProj && proj != nil {
		defer func() {
			if closeErr := proj.Close(); closeErr != nil {
				retErr = errors.Join(retErr, closeErr)
			}
		}()
	}
	if err := attachInitialProjectionStreams(proj, cfg.OperationStreams); err != nil {
		return err
	}

	return runWorkbenchLoop(ctx, cfg, proj, guard)
}

func attachInitialProjectionStreams(proj ProjectionSource, streams []*events.OperationStream) error {
	if proj == nil {
		return nil
	}
	for _, stream := range streams {
		if err := proj.AttachOperationStream(stream); err != nil {
			return err
		}
	}
	return nil
}

func resolveProjection(ctx context.Context, cfg Config) (ProjectionSource, bool, error) {
	if cfg.Projection != nil {
		return cfg.Projection, false, nil
	}
	if cfg.Engine == nil {
		return nil, false, nil
	}
	p, err := cfg.Engine.NewProjection(ctx, cfg.ProjectionConfig)
	if err != nil {
		return nil, false, err
	}
	if p == nil {
		return nil, false, nil
	}
	return p, true, nil
}

func runWorkbenchLoop(ctx context.Context, cfg Config, proj ProjectionSource, guard *tuiview.TerminalGuard) error {
	effectiveProfile := tuiview.ResolveColorProfile(cfg.ColorProfile)
	model := newModelWithActions(ModelOptions{
		InitialView:       cfg.InitialView,
		InitialWidth:      cfg.InitialWidth,
		InitialHeight:     cfg.InitialHeight,
		DisableAltScreen:  cfg.DisableAltScreen,
		ColorProfile:      cfg.ColorProfile,
		RequestColorProbe: !cfg.DisableInput && !cfg.DisableRenderer && effectiveProfile != termstyle.ProfileNone,
		InitialTarget:     cfg.InitialTarget,
		MaxLogLines:       cfg.MaxLogLines,
		CanTakeover:       cfg.OnTakeover != nil,
		Catalog:           cfg.Catalog,
		Locale:            cfg.Locale,
		OnLocaleChange:    cfg.OnLocaleChange,
		OnViewRender:      cfg.OnViewRender,
	}, nil)
	firstPass := true

	for {
		nextModel, err := runSingleProgramPass(ctx, cfg, proj, model, firstPass)
		firstPass = false
		if err != nil {
			return err
		}
		model = nextModel
		takeoverReq, hasTakeover := model.PendingTakeover()
		if !hasTakeover {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		model.resetActiveStreams()
		takeoverErr, termErr := runSupervisedTakeover(ctx, cfg.OnTakeover, takeoverReq, guard)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if termErr != nil {
			return errors.Join(takeoverErr, termErr)
		}
		model.session.quitting = false
		model.applyTakeoverResult(TakeoverResultMsg{Target: takeoverReq.TargetSpec, Err: takeoverErr})
	}
}

func runSupervisedTakeover(ctx context.Context, fn TakeoverFunc, req TakeoverRequest, guard *tuiview.TerminalGuard) (takeoverErr, termErr error) {
	if fn == nil {
		return ErrTakeoverDisabled, nil
	}
	if err := guard.Release(); err != nil {
		return nil, err
	}
	takeoverErr = conc.RunScoped(ctx, func(tCtx context.Context, _ *conc.Nursery) error {
		return fn(tCtx, req)
	})
	if ctx.Err() == nil {
		if reErr := guard.Reenter(); reErr != nil {
			return takeoverErr, reErr
		}
	}
	return takeoverErr, nil
}

func runSingleProgramPass(
	ctx context.Context,
	cfg Config,
	proj ProjectionSource,
	seed Model,
	attachInitialStreams bool,
) (Model, error) {
	actionCh := make(chan actionRequest, defaultActionQueueCap)
	seed.session.actions = actionCh
	finalModel := seed
	defer func() {
		finalModel.modals.vault.Close()
		finalModel.modals.nodeForm.Close()
		seed.modals.vault.Close()
		seed.modals.nodeForm.Close()
		drainActionPassphrases(actionCh)
	}()

	scopeErr := conc.RunScoped(ctx, func(scopeCtx context.Context, nursery *conc.Nursery) error {
		prog := buildTeaProgram(scopeCtx, cfg, seed)
		ctrl := &workbenchController{
			cfg:  cfg,
			proj: proj,
			prog: prog,
		}
		if err := startBackgroundWatchers(nursery, cfg, proj, prog, actionCh, ctrl, attachInitialStreams); err != nil {
			return err
		}
		if cfg.Inventory != nil || cfg.InventorySnap != nil || cfg.Engine != nil {
			actionCh <- actionRequest{kind: actionRefreshInventory}
		}
		outModel, runErr := prog.Run()
		if fm, ok := outModel.(Model); ok {
			finalModel = fm
		}
		return tuiview.ClassifyProgramExitError(ctx, runErr)
	})
	return finalModel, scopeErr
}

func drainActionPassphrases(ch <-chan actionRequest) {
	for {
		select {
		case req := <-ch:
			clear(req.passphrase)
			clear(req.secretBytes)
		default:
			return
		}
	}
}

func buildTeaProgram(scopeCtx context.Context, cfg Config, model Model) *tea.Program {
	return tuiview.BuildTeaProgram(scopeCtx, tuiview.ProgramOptions{
		Input:                cfg.Input,
		Output:               cfg.Output,
		Environment:          cfg.Environment,
		ColorProfile:         cfg.ColorProfile,
		DisableInput:         cfg.DisableInput,
		DisableRenderer:      cfg.DisableRenderer,
		DisableSignalHandler: cfg.DisableSignalHandler,
		InitialWidth:         cfg.InitialWidth,
		InitialHeight:        cfg.InitialHeight,
	}, model)
}

type lineBufferedLogWriter struct {
	ctx    context.Context
	prog   *tea.Program
	emit   func(tea.Msg)
	target string
	mu     sync.Mutex
	buf    []byte
}

func (w *lineBufferedLogWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := string(bytes.TrimSuffix(w.buf[:idx], []byte{'\r'}))
		w.buf = w.buf[idx+1:]
		w.emitLineLocked(line, false)
	}
	if len(w.buf) >= maxLineBufferBytes {
		line := string(w.buf[:maxLineBufferBytes])
		w.buf = w.buf[maxLineBufferBytes:]
		w.emitLineLocked(line, true)
	}
	return len(p), nil
}

func (w *lineBufferedLogWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) == 0 {
		return
	}
	line := string(bytes.TrimSuffix(w.buf, []byte{'\r'}))
	w.buf = nil
	w.emitLineLocked(line, false)
}

func (w *lineBufferedLogWriter) emitLineLocked(line string, truncated bool) {
	if line == "" && !truncated {
		return
	}
	msg := LogChunkMsg{
		Target:     w.target,
		Stream:     events.OutputStreamStdout,
		Text:       line,
		Truncated:  truncated,
		OccurredAt: time.Now().UTC(),
	}
	if w.emit != nil {
		w.emit(msg)
		return
	}
	sendMsg(w.ctx, w.prog, msg)
}
