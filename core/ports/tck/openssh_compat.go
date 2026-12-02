package tck

// 本文件承载 DiagnosticSink（ADR-019 C3）的 TCK 契约；
// 交互/终端/传输/多路复用相关的 OpenSSH 线缆协议可选扩展校验已随其主套件下沉至 internal/tckinteract 与 internal/tcktransport。

import (
	"context"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

// DiagnosticSinkFixture 描述 DiagnosticSink（ADR-019 C3）契约测试夹具。
type DiagnosticSinkFixture struct {
	NewSink func(t *testing.T) (ports.DiagnosticSink, func() []ports.DiagnosticRecord)
}

// RunDiagnosticSinkSuite 验证 DiagnosticSink 对零值/无效记录的安全静默、正常记录交付与并发写入无泄漏契约。
func RunDiagnosticSinkSuite(t *testing.T, fx DiagnosticSinkFixture) {
	t.Helper()
	requireTrue(t, fx.NewSink != nil, "DiagnosticSinkFixture.NewSink 不能为 nil")
	t.Run("ValidationAndConcurrentEmit", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		sink, observe := fx.NewSink(t)
		var nilCtx context.Context
		var zeroRec ports.DiagnosticRecord
		r1, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 1, Scope: "dial", HostLabel: "web-01", Message: "dialing endpoint"})
		requireNoErr(t, err, "NewDiagnosticRecord(1)")
		r2, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 3, Scope: "auth", Message: "trying publickey"})
		requireNoErr(t, err, "NewDiagnosticRecord(3)")
		sink.Emit(nilCtx, r1)
		sink.Emit(ctx, zeroRec)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		sink.Emit(canceled, r1)
		sink.Emit(ctx, r1)
		sink.Emit(ctx, r2)
		if observe != nil {
			got := observe()
			requireTrue(t, len(got) >= 2 && got[0].Equal(r1) && got[1].Equal(r2), "DiagnosticSink 须保序接收有效诊断并忽略无效输入")
		}
		err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			for range 4 {
				if gErr := n.Go(func(c context.Context) error {
					sink.Emit(c, r1)
					return nil
				}); gErr != nil {
					return gErr
				}
			}
			return nil
		})
		requireNoErr(t, err, "DiagnosticSink 并发 Emit")
	})
}
