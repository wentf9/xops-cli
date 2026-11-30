package tui

import (
	"context"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

func startBackgroundWatchers(
	nursery *conc.Nursery,
	cfg Config,
	proj ProjectionSource,
	prog *tea.Program,
	actionCh <-chan actionRequest,
	ctrl *workbenchController,
	attachInitialStreams bool,
) error {
	if proj != nil {
		if err := nursery.Go(func(wCtx context.Context) error { return watchProjection(wCtx, proj, prog) }); err != nil {
			return err
		}
	}
	if bus := resolveRawSystemBus(cfg, proj); bus != nil {
		if err := nursery.Go(func(wCtx context.Context) error { return watchSystemBus(wCtx, bus, prog) }); err != nil {
			return err
		}
	}
	if cfg.ExternalMsgs != nil {
		if err := nursery.Go(func(wCtx context.Context) error { return tuiview.WatchExternalMsgs(wCtx, cfg.ExternalMsgs, prog) }); err != nil {
			return err
		}
	}
	if proj == nil && attachInitialStreams {
		if err := tuiview.WatchInitialOperationStreams(nursery, cfg.OperationStreams, prog, ErrInvalidEvent); err != nil {
			return err
		}
	}
	return nursery.Go(func(wCtx context.Context) error { return ctrl.run(wCtx, actionCh) })
}

func resolveRawSystemBus(cfg Config, proj ProjectionSource) *events.SystemBus {
	if proj != nil {
		return nil
	}
	if cfg.SystemBus != nil {
		return cfg.SystemBus
	}
	if cfg.Engine != nil {
		return cfg.Engine.SystemBus()
	}
	return nil
}

func watchProjection(ctx context.Context, proj ProjectionSource, prog *tea.Program) error {
	var since uint64
	if snap := proj.Snapshot(); snap.IsValid() {
		since = snap.Version()
		sendMsg(ctx, prog, ProjectionUpdatedMsg{Snapshot: snap})
	}
	for {
		snap, err := proj.WaitUpdate(ctx, since)
		if err != nil {
			return nil
		}
		if snap.IsValid() {
			since = snap.Version()
			sendMsg(ctx, prog, ProjectionUpdatedMsg{Snapshot: snap})
		}
	}
}

func watchSystemBus(ctx context.Context, bus *events.SystemBus, prog *tea.Program) error {
	return tuiview.WatchSystemBus(ctx, bus, prog, ErrInvalidEvent, func(delta, total uint64) tea.Msg {
		return SystemBusDroppedMsg{Delta: delta, Total: total}
	})
}

func watchOperationStream(ctx context.Context, stream *events.OperationStream, prog *tea.Program) error {
	return tuiview.WatchOperationStream(ctx, stream, prog, ErrInvalidEvent)
}

func closeStreamIfNonNil(s *events.OperationStream)               { tuiview.CloseStreamIfNonNil(s) }
func sendMsg(ctx context.Context, prog *tea.Program, msg tea.Msg) { tuiview.SendMsg(ctx, prog, msg) }
