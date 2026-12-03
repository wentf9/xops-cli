package mux_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestMuxSocket_RealSSHAndSimLoopback_PlanKindScriptExclusiveStdin 验证 ADR-022 R-B8 端到端链路：
//  1. 真实 x/crypto/ssh + remotesess + mux.Serve + mux.DialMux 复用链路下，PlanKindScript 严格仅投递一次 StdinPayload（0 双发）并拒绝非空 Stdin 与 StdinPipe；
//  2. sim.SimDialer（memtree.RemoteSession）作为 mux.Serve 上游时，经 muxstream 执行 PlanKindScript 正常收口（根治评审 #8 Blocker 场景）。
func TestMuxSocket_RealSSHAndSimLoopback_PlanKindScriptExclusiveStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo mux-loopback-once\n",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	wantPayload, _ := scriptCmd.StdinPayload()

	t.Run("RealSSHUpstream", func(t *testing.T) {
		upConn, hop, dig := dialLoopbackRealSSH(t, ctx)
		defer func() { _ = upConn.Close() }()
		runMuxScriptLoopbackCase(t, ctx, upConn, dig, hop.Endpoint(), scriptCmd, wantPayload)
	})

	t.Run("SimUpstreamMemtree", func(t *testing.T) {
		simDialer := sim.NewSimDialer(nil, nil)
		singlePlan, _ := tck.MustHopAndPlan(t)
		hop0, _ := singlePlan.HopAt(0)
		dig0, _ := singlePlan.HopDigestAt(0)
		upConn, dErr := simDialer.DialHop(ctx, hop0, dig0, nil)
		if dErr != nil {
			t.Fatalf("sim DialHop: %v", dErr)
		}
		defer func() { _ = upConn.Close() }()
		runMuxScriptLoopbackCase(t, ctx, upConn, dig0, hop0.Endpoint(), scriptCmd, "tck-ok\n")
	})
}

func runMuxScriptLoopbackCase(
	t *testing.T,
	ctx context.Context,
	upConn ports.TransportConn,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	scriptCmd execution.CommandPlan,
	wantStdout string,
) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "script-e2e.sock"))
	m := mux.NewMuxSocket(mux.Config{})

	ready := make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, upConn, nil)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			select {
			case <-ready:
			case <-c.Done():
				return c.Err()
			}
			mc, dErr := m.DialMux(c, sockPath, dig, ep)
			if dErr != nil {
				return dErr
			}
			defer func() { _ = mc.Close() }()
			if vErr := verifyMuxConnScriptExclusiveStdin(c, mc, scriptCmd, wantStdout); vErr != nil {
				return vErr
			}
			exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
			_, cErr := m.Control(c, exitReq)
			return cErr
		})
	})
	if err != nil {
		t.Fatalf("mux PlanKindScript 端到端链路失败: %v", err)
	}
}

func verifyMuxConnScriptExclusiveStdin(ctx context.Context, mc ports.TransportConn, scriptCmd execution.CommandPlan, wantStdout string) error {
	sess1, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess1.Close() }()
	if sErr := sess1.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader("extra")}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("mux PlanKindScript + 非空 Stdin 期望 ErrInvalidArgument")
	}
	var outBuf bytes.Buffer
	if sErr := sess1.Start(ctx, scriptCmd, ports.ExecStreams{Stdout: &outBuf}); sErr != nil {
		return sErr
	}
	out, err := sess1.Wait(ctx)
	if err != nil {
		return err
	}
	if comp, ok := out.(*execution.OutcomeCompleted); !ok || !comp.Succeeded() {
		return errors.New("mux PlanKindScript 期望成功完成")
	}
	if outBuf.String() != wantStdout {
		return errors.New("mux PlanKindScript 输出与单次投递预期不符: got=" + outBuf.String())
	}

	sess2, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess2.Close() }()
	if _, pErr := sess2.StdinPipe(); pErr != nil {
		return pErr
	}
	if sErr := sess2.Start(ctx, scriptCmd, ports.ExecStreams{}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("mux StdinPipe + PlanKindScript 期望 ErrInvalidArgument")
	}
	return nil
}
