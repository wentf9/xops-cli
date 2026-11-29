package sessplan

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

// RunMuxProxyLoop 在 conc.RunScoped 监督下完成 `-O proxy` 可关闭 stdin 与 stdout 的双向中继，
// 同步响应取消、远端先达 EOF 与写错打断，确保零死锁、零 goroutine 泄漏。
func RunMuxProxyLoop(ctx context.Context, conn net.Conn, stdin io.ReadCloser, stdout io.Writer) error {
	var aborted atomic.Bool
	var abortOnce sync.Once
	abort := func() { abortOnce.Do(func() { aborted.Store(true); _ = CloseClosers(conn, stdin) }) }
	defer abort()
	runErr := conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer RegisterSyncAbort(wCtx, abort)()
		if stdout == nil {
			return CopyMuxStdin(conn, stdin, &aborted, nil)
		}
		if stdin != nil {
			if err := n.Go(func(context.Context) error { return CopyMuxStdin(conn, stdin, &aborted, abort) }); err != nil {
				abort()
				return err
			}
		}
		err := CopyMuxStream(stdout, conn, &aborted)
		abort()
		return err
	})
	return FirstNonNilErr(runErr, ctx.Err())
}

// ValidateForwardSpecAndBindOpts 校验隧道转发规格、可选绑定选项与对应转发/TUN 端口可用性。
func ValidateForwardSpecAndBindOpts(
	spec ports.ForwardSpec,
	bindOpt algebraic.Option[ports.ForwardBindOptions],
	hasTUNDevice, hasForwarder bool,
) (ports.ForwardBindOptions, error) {
	var zero ports.ForwardBindOptions
	if !spec.IsValid() {
		return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardSpec"))
	}
	bindOpts := ports.DefaultForwardBindOptions()
	if opt, hasOpt := bindOpt.Get(); hasOpt {
		if !opt.IsValid() {
			return zero, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "BindOptions"))
		}
		bindOpts = opt
	}
	if spec.Direction() == ports.ForwardTUN && hasTUNDevice {
		return bindOpts, nil
	}
	if !hasForwarder {
		return zero, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ForwarderPort"))
	}
	return bindOpts, nil
}

// PrepareMuxOpTarget 解析多路复用控制操作对应的目标跳板、节点标识、有效套接字路径与生效主控模式。
func PrepareMuxOpTarget(
	connPlan plan.SealedConnectionPlan,
	explicitNodeID string,
	sockOpt algebraic.Option[pathalg.LocalSourcePath],
	env ports.EnvPort,
) (zh plan.HopSpec, nodeID string, zp pathalg.LocalSourcePath, eff option.ControlMasterMode, err error) {
	targetHop, nodeID, err := ResolvePlanTargetAndNode(connPlan, explicitNodeID)
	if err != nil {
		return zh, "", zp, option.ControlMasterNo, err
	}
	cp := targetHop.Transport().ControlPolicy()
	if cp.IsDisabled() {
		return zh, "", zp, option.ControlMasterNo, domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", "none"))
	}
	eff = cp.EffectiveMaster()
	if p, ok := sockOpt.Get(); ok {
		if !cp.Path().IsEnabled() {
			eff = cp.Master()
		}
		if !p.IsValid() {
			return zh, "", zp, option.ControlMasterNo, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SocketPath"))
		}
		return targetHop, nodeID, p, eff, nil
	}
	sockPath, err := ExpandControlPath(targetHop, cp.Path(), env)
	return targetHop, nodeID, sockPath, eff, err
}
