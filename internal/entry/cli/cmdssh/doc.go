// Package cmdssh 实现 XOps v2 的 ssh、exec、tunnel/forward 与 mux 命令行入站适配器。
package cmdssh

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
)

type targetResolverClient interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
}

type tunnelClient interface {
	StartForward(ctx context.Context, req engine.StartForwardRequest) (engine.ForwardInfo, error)
	StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error
}

type muxClient interface {
	StartControlMaster(ctx context.Context, req engine.ControlMasterRequest) (engine.ControlMasterInfo, error)
	StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error
	ProbeMux(ctx context.Context, req engine.MuxControlRequest) (engine.MuxControlResponse, error)
	ControlMux(ctx context.Context, req engine.MuxControlRequest) (engine.MuxControlResponse, error)
	RunMuxProxy(ctx context.Context, req engine.MuxControlRequest, stdin io.ReadCloser, stdout io.Writer) error
	QueryMuxConnInfo(ctx context.Context, req engine.MuxControlRequest) (engine.MuxConnInfo, error)
	QueryMuxChannels(ctx context.Context, req engine.MuxControlRequest) (engine.ActiveChannelSnapshot, error)
}

var (
	_ targetResolverClient = (*engine.SessionFacade)(nil)
	_ tunnelClient         = (*engine.SessionFacade)(nil)
	_ muxClient            = (*engine.SessionFacade)(nil)
)

const defaultCleanupTimeout = 5 * time.Second

func startForwardsWithBindOptions(
	ctx context.Context,
	client tunnelClient,
	rc engine.RemoteCall,
	specs []engine.ForwardSpec,
	bindOpts algebraic.Option[engine.ForwardBindOptions],
) ([]engine.ForwardInfo, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	infos := make([]engine.ForwardInfo, 0, len(specs))
	for _, spec := range specs {
		info, err := client.StartForward(ctx, engine.StartForwardRequest{
			RemoteCall:  rc,
			Spec:        spec,
			BindOptions: bindOpts,
		})
		if err != nil {
			_ = stopForwards(ctx, client, infos)
			return nil, err
		}
		infos = append(infos, info)
	}
	return infos, nil
}

func stopForwards(ctx context.Context, client tunnelClient, infos []engine.ForwardInfo) error {
	if len(infos) == 0 {
		return nil
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	var errs []error
	for i := len(infos) - 1; i >= 0; i-- {
		if infos[i].IsValid() {
			if err := client.StopForward(stopCtx, infos[i].Handle()); err != nil && !errors.Is(err, engine.ErrHandleNotFound) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func waitForwards(ctx context.Context, infos []engine.ForwardInfo, master *engine.ControlMasterInfo) error {
	waiters := collectForwardWaiters(infos, master)
	if len(waiters) == 0 {
		<-ctx.Done()
		return nil
	}
	doneCh := make(chan error, len(waiters))
	var once sync.Once
	signalDone := func(err error) {
		once.Do(func() { doneCh <- err })
	}
	return conc.RunScoped(ctx, func(scopedCtx context.Context, n *conc.Nursery) error {
		if err := spawnWaiters(n, waiters, signalDone); err != nil {
			return err
		}
		select {
		case <-scopedCtx.Done():
			return nil
		case err := <-doneCh:
			return err
		}
	})
}

func collectForwardWaiters(infos []engine.ForwardInfo, master *engine.ControlMasterInfo) []func(context.Context) error {
	waiters := make([]func(context.Context) error, 0, len(infos)+1)
	if master != nil && master.IsValid() && !master.ReusedExisting() {
		m := *master
		waiters = append(waiters, m.Wait)
	}
	for _, info := range infos {
		if info.IsValid() {
			fi := info
			waiters = append(waiters, fi.Wait)
		}
	}
	return waiters
}

func spawnWaiters(n *conc.Nursery, waiters []func(context.Context) error, signalDone func(error)) error {
	for _, w := range waiters {
		waitFn := w
		if err := n.Go(func(childCtx context.Context) error {
			err := waitFn(childCtx)
			if childCtx.Err() == nil {
				signalDone(err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
