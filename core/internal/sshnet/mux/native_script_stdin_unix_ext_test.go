//go:build unix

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
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestNativeMuxOutbound_PlanKindScriptExclusiveStdin 验证 ADR-022 R-B8 原生 OpenSSH ControlMaster 契约：
//  1. PlanKindScript 携带非空 streams.Stdin 必须在启动前失败关闭返回 ErrInvalidArgument；
//  2. PlanKindScript 与预借 StdinPipe 混用必须返回 ErrInvalidArgument；
//  3. PlanKindScript(Stdin: nil) 正常经 FD 唯一投递一次脚本正文且零双发、零泄漏。
func TestNativeMuxOutbound_PlanKindScriptExclusiveStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "native-script.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	master := &mockNativeMaster{pid: 8899}

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	ready := make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return master.serve(srvCtx, ln)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			defer cancelSrv()
			select {
			case <-ready:
			case <-c.Done():
				return c.Err()
			}
			return verifyNativeMuxScriptExclusiveStdin(t, c, m, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("原生 ControlMaster PlanKindScript 独占 stdin 校验失败: %v", err)
	}
}

func verifyNativeMuxScriptExclusiveStdin(t *testing.T, ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath) error {
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	mc, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()

	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		return err
	}
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo native-script\n",
	})
	if err != nil {
		return err
	}

	// 1. 非空 streams.Stdin 必须被拒绝且不阻塞后续 Stdin: nil 启动。
	sess1, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess1.Close() }()
	if sErr := sess1.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader("extra")}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("nativemux PlanKindScript + 非空 Stdin 期望 ErrInvalidArgument")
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
		return errors.New("nativemux PlanKindScript 期望退出码 0")
	}
	if got, want := outBuf.String(), "OUT:sh -s:echo native-script\n"; got != want {
		return errors.New("nativemux PlanKindScript 标准输入投递内容异常: got=" + got)
	}

	// 2. 预借 StdinPipe 与 PlanKindScript 互斥。
	sess2, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess2.Close() }()
	if _, pErr := sess2.StdinPipe(); pErr != nil {
		return pErr
	}
	if sErr := sess2.Start(ctx, scriptCmd, ports.ExecStreams{}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("nativemux StdinPipe + PlanKindScript 期望 ErrInvalidArgument")
	}
	return nil
}
