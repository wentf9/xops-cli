package tck

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type ClockFixture struct {
	NewClock      func(t *testing.T) ports.Clock
	Advance       func(d time.Duration)
	SleepDuration time.Duration
}

type ProcessFixture struct {
	NewProcess    func(t *testing.T) ports.ProcessPort
	EchoSpec      ports.ProcessSpec
	FailSpec      ports.ProcessSpec
	DialStdioSpec ports.ProcessSpec
}

func RunClockSuite(t *testing.T, fx ClockFixture) {
	t.Helper()
	requireTrue(t, fx.NewClock != nil, "ClockFixture.NewClock 不能为 nil")
	step := fx.SleepDuration
	if step <= 0 {
		step = 15 * time.Millisecond
	}
	t.Run("NowSinceTimerAndSleep", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		clk := fx.NewClock(t)
		t0 := clk.Now()
		requireTrue(t, !t0.IsZero(), "Clock.Now() 不能返回零时刻")
		requireTrue(t, clk.Since(t0) >= 0, "Clock.Since(t0) 不能为负")
		var nilCtx context.Context
		requireErrIs(t, clk.Sleep(nilCtx, step), ports.ErrNilContext, "Sleep(nil ctx)")
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		requireErrIs(t, clk.Sleep(canceled, time.Hour), context.Canceled, "已取消 ctx 的 Sleep 必须立即返回 context.Canceled")
		sleepDone := make(chan struct{})
		err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			if gErr := n.Go(func(c context.Context) error {
				defer close(sleepDone)
				return clk.Sleep(c, step)
			}); gErr != nil {
				return gErr
			}
			if fx.Advance != nil {
				return n.Go(func(c context.Context) error {
					return driveVirtualClockUntilDone(c, fx.Advance, step, sleepDone)
				})
			}
			return nil
		})
		requireNoErr(t, err, "Sleep 正常等待")
		verifyClockTimerReset(t, clk, fx.Advance, step)
	})
}

func driveVirtualClockUntilDone(ctx context.Context, advance func(time.Duration), step time.Duration, done <-chan struct{}) error {
	tk := time.NewTicker(time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-tk.C:
			advance(step)
		}
	}
}

func verifyClockTimerReset(t *testing.T, clk ports.Clock, advance func(time.Duration), step time.Duration) {
	t.Helper()
	tm := clk.NewTimer(time.Hour)
	requireTrue(t, tm != nil, "NewTimer 不能返回 nil")
	_ = tm.Stop()
	tm.Reset(step)
	timerDone := make(chan struct{})
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			defer close(timerDone)
			select {
			case fired := <-tm.C():
				if fired.IsZero() {
					return fmt.Errorf("timer 到期时间不能为零")
				}
				return nil
			case <-time.After(2 * time.Second):
				return fmt.Errorf("timer 重置后未在预期时间内触发")
			case <-c.Done():
				return c.Err()
			}
		}); gErr != nil {
			return gErr
		}
		if advance != nil {
			return n.Go(func(c context.Context) error {
				return driveVirtualClockUntilDone(c, advance, step, timerDone)
			})
		}
		return nil
	})
	requireNoErr(t, err, "Timer 重置与到期验证")
}

func RunEntropySuite(t *testing.T, newEntropy func(t *testing.T) ports.Entropy) {
	t.Helper()
	requireTrue(t, newEntropy != nil, "newEntropy 工厂不能为 nil")
	t.Run("DirectReaderCompatibility", func(t *testing.T) {
		ent := newEntropy(t)
		buf := make([]byte, 32)
		n, err := io.ReadFull(ent, buf)
		requireNoErr(t, err, "io.ReadFull(Entropy)")
		requireTrue(t, n == 32, "Entropy 必须完整填满请求切片")
		t1, err := security.NewTraceIDFrom(ent)
		requireNoErr(t, err, "NewTraceIDFrom(1)")
		t2, err := security.NewTraceIDFrom(ent)
		requireNoErr(t, err, "NewTraceIDFrom(2)")
		requireTrue(t, t1.IsValid() && t2.IsValid() && !t1.Equal(t2), "连续生成的 TraceID 必须有效且互不相同")
		op1, err := security.NewOperationIDFrom(ent)
		requireNoErr(t, err, "NewOperationIDFrom")
		nonce, err := security.NewApprovalNonceFrom(ent)
		requireNoErr(t, err, "NewApprovalNonceFrom")
		hid, err := plan.NewHandleIDFrom(ent)
		requireNoErr(t, err, "NewHandleIDFrom")
		pid, err := ports.NewProcessInstanceIDFrom(ent)
		requireNoErr(t, err, "NewProcessInstanceIDFrom")
		requireTrue(t, op1.IsValid() && nonce != ([16]byte{}) && hid.IsValid() && pid.IsValid(), "全部领域/端口 ID 构造均须成功")
	})
	t.Run("ConcurrentIDGeneration", func(t *testing.T) {
		verifyConcurrentEntropy(t, newEntropy)
	})
}

func verifyConcurrentEntropy(t *testing.T, newEntropy func(t *testing.T) ports.Entropy) {
	t.Helper()
	defer VerifyNoLeaks(t)
	ent := newEntropy(t)
	var mu sync.Mutex
	seenTrace := make(map[string]bool, 32)
	seenProc := make(map[string]bool, 32)
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for range 8 {
			if gErr := n.Go(func(context.Context) error {
				return drawConcurrentIDs(ent, &mu, seenTrace, seenProc)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	requireNoErr(t, err, "并发 Entropy ID 生成")
	requireTrue(t, len(seenTrace) == 32 && len(seenProc) == 32, "并发生成 32 组标识须全部互异")
}

func drawConcurrentIDs(ent ports.Entropy, mu *sync.Mutex, seenTrace, seenProc map[string]bool) error {
	for range 4 {
		tid, err := security.NewTraceIDFrom(ent)
		if err != nil {
			return err
		}
		pid, err := ports.NewProcessInstanceIDFrom(ent)
		if err != nil {
			return err
		}
		mu.Lock()
		dup := seenTrace[tid.String()] || seenProc[pid.String()]
		seenTrace[tid.String()], seenProc[pid.String()] = true, true
		mu.Unlock()
		if dup {
			return fmt.Errorf("并发熵源产出重复标识")
		}
	}
	return nil
}

func RunProcessSuite(t *testing.T, fx ProcessFixture) {
	t.Helper()
	requireTrue(t, fx.NewProcess != nil && fx.EchoSpec.IsValid(), "ProcessFixture 必须提供 NewProcess 与有效 EchoSpec")
	t.Run("ValidationRunAndStdio", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		proc := fx.NewProcess(t)
		var nilCtx context.Context
		var zeroSpec ports.ProcessSpec
		_, err := proc.Run(nilCtx, fx.EchoSpec, nil)
		requireErrIs(t, err, ports.ErrNilContext, "Run(nil ctx)")
		_, err = proc.Run(ctx, zeroSpec, nil)
		requireErr(t, err, "Run(zero spec)")
		res, err := proc.Run(ctx, fx.EchoSpec, strings.NewReader("tck-process-stdin"))
		requireNoErr(t, err, "Run(EchoSpec)")
		requireTrue(t, res.IsValid() && res.Succeeded() && bytes.Contains(res.Stdout(), []byte("tck-process-stdin")), "回显子进程须成功并包含预期输出")
		if fx.FailSpec.IsValid() {
			fRes, fErr := proc.Run(ctx, fx.FailSpec, nil)
			requireNoErr(t, fErr, "Run(FailSpec)")
			requireTrue(t, fRes.IsValid() && !fRes.Succeeded(), "非零退出子进程 Succeeded 须为 false")
		}
		verifyProcessInteractive(t, ctx, proc, fx)
		if fx.DialStdioSpec.IsValid() {
			conn, dErr := proc.DialStdio(ctx, fx.DialStdioSpec)
			requireNoErr(t, dErr, "DialStdio")
			_, wErr := conn.Write([]byte("ping"))
			requireNoErr(t, wErr, "DialStdio.Write")
			reply := make([]byte, 4)
			_, rErr := io.ReadFull(conn, reply)
			requireNoErr(t, rErr, "DialStdio.Read")
			requireTrue(t, bytes.Equal(reply, []byte("ping")), "DialStdio 回显数据不匹配")
			requireNoErr(t, conn.Close(), "DialStdio.Close")
		}
	})
}

func verifyProcessInteractive(t *testing.T, ctx context.Context, proc ports.ProcessPort, fx ProcessFixture) {
	t.Helper()
	var nilCtx context.Context
	var zeroSpec ports.ProcessSpec
	_, err := proc.RunInteractive(nilCtx, fx.EchoSpec, ports.InteractiveProcessIO{})
	requireErrIs(t, err, ports.ErrNilContext, "RunInteractive(nil ctx)")
	_, err = proc.RunInteractive(ctx, zeroSpec, ports.InteractiveProcessIO{})
	requireErr(t, err, "RunInteractive(zero spec)")
	var outBuf, errBuf bytes.Buffer
	st, err := proc.RunInteractive(ctx, fx.EchoSpec, ports.InteractiveProcessIO{
		Stdin:  strings.NewReader("tck-interactive-stream"),
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	requireNoErr(t, err, "RunInteractive(EchoSpec)")
	requireTrue(t, st != nil && st.IsValid() && st.IsSuccess() && bytes.Contains(outBuf.Bytes(), []byte("tck-interactive-stream")), "RunInteractive 须成功流式回显")
	if fx.FailSpec.IsValid() {
		fSt, fErr := proc.RunInteractive(ctx, fx.FailSpec, ports.InteractiveProcessIO{})
		requireNoErr(t, fErr, "RunInteractive(FailSpec)")
		requireTrue(t, fSt != nil && fSt.IsValid() && !fSt.IsSuccess(), "RunInteractive 非零退出 IsSuccess 须为 false")
	}
}
