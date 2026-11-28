package muxdaemon_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func zeroVal[T any]() (z T) { return z }

type stubDaemonClient struct {
	startMasterErr error
	startFwdErr    error
	seenReq        engine.ControlMasterRequest
	seenFwdReqs    []engine.StartForwardRequest
	masterCalls    int
}

func (s *stubDaemonClient) StartControlMaster(_ context.Context, req engine.ControlMasterRequest) (engine.ControlMasterInfo, error) {
	s.masterCalls++
	s.seenReq = req
	if s.startMasterErr != nil {
		return zeroVal[engine.ControlMasterInfo](), s.startMasterErr
	}
	return zeroVal[engine.ControlMasterInfo](), errors.New("unexpected success in stub")
}
func (s *stubDaemonClient) StopControlMaster(context.Context, plan.ManagedHandle[plan.KindMux]) error {
	return nil
}
func (s *stubDaemonClient) StartForward(_ context.Context, req engine.StartForwardRequest) (engine.ForwardInfo, error) {
	s.seenFwdReqs = append(s.seenFwdReqs, req)
	if s.startFwdErr != nil {
		return zeroVal[engine.ForwardInfo](), s.startFwdErr
	}
	return zeroVal[engine.ForwardInfo](), errors.New("unexpected")
}
func (s *stubDaemonClient) StopForward(context.Context, plan.ManagedHandle[plan.KindTunnel]) error {
	return nil
}

type resolvingDaemonClient struct {
	stubDaemonClient
	resolveCalls int
	resolveErr   error
}

func (r *resolvingDaemonClient) ResolveTarget(_ context.Context, _ engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	r.resolveCalls++
	return zeroVal[engine.ResolvedTarget](), r.resolveErr
}

func TestRun_PublicValidationFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var nilCtx context.Context
	if err := muxdaemon.Run(nilCtx, muxdaemon.Config{}); !errors.Is(err, muxdaemon.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际=%v", err)
	}
	if err := muxdaemon.Run(ctx, muxdaemon.Config{}); !errors.Is(err, muxdaemon.ErrInvalidConfig) {
		t.Fatalf("nil client 期望 ErrInvalidConfig，实际=%v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	stub := &stubDaemonClient{startMasterErr: errors.New("start failed")}
	if err := muxdaemon.Run(canceled, muxdaemon.Config{Client: stub, TargetSpec: "h1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 期望 context.Canceled，实际=%v", err)
	}

	if err := muxdaemon.Run(ctx, muxdaemon.Config{Client: stub}); !errors.Is(err, muxdaemon.ErrInvalidConfig) {
		t.Fatalf("空目标期望 ErrInvalidConfig，实际=%v", err)
	}
	if err := muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     stub,
		TargetSpec: "h1",
		Forwards:   []engine.ForwardSpec{zeroVal[engine.ForwardSpec]()},
	}); !errors.Is(err, muxdaemon.ErrInvalidConfig) {
		t.Fatalf("无效 ForwardSpec 期望 ErrInvalidConfig，实际=%v", err)
	}
	if err := muxdaemon.Run(ctx, muxdaemon.Config{
		Client:          stub,
		TargetSpec:      "h1",
		ShutdownTimeout: algebraic.Some(algebraic.ZeroDuration()),
	}); !errors.Is(err, muxdaemon.ErrInvalidConfig) {
		t.Fatalf("零 ShutdownTimeout 期望 ErrInvalidConfig，实际=%v", err)
	}

	// 验证自动补全 ControlMaster=yes 与显式 SocketPath -> ControlPath 映射。
	sock, err := pathalg.ParseLocalSourcePath("/tmp/xops-mux-public-test.sock")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	err = muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     stub,
		TargetSpec: "deploy@host.internal",
		SocketPath: algebraic.Some(sock),
	})
	if !errors.Is(err, stub.startMasterErr) {
		t.Fatalf("应透传 StartControlMaster 错误，实际=%v", err)
	}
	ctrl := stub.seenReq.CLIOptions.Control()
	if !ctrl.Master().IsSet() || ctrl.Path().IsUnset() {
		t.Fatalf("应自动补全 ControlMaster 与 ControlPath，实际=%+v", ctrl)
	}
}

func TestStructuredErrors_BilingualRender(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	stub := &stubDaemonClient{}
	cases := []struct {
		name   string
		err    error
		wantID domi18n.MessageID
		wantZH string
	}{
		{
			name:   "nil_client",
			err:    muxdaemon.Run(context.Background(), muxdaemon.Config{}),
			wantID: i18n.KeyMuxDaemonNilClient,
			wantZH: "Client 不能为空",
		},
		{
			name:   "missing_target",
			err:    muxdaemon.Run(context.Background(), muxdaemon.Config{Client: stub}),
			wantID: i18n.KeyMuxDaemonMissingTarget,
			wantZH: "TargetSpec 与 Target 至少须指定一项",
		},
		{
			name:   "invalid_forward",
			err:    muxdaemon.Run(context.Background(), muxdaemon.Config{Client: stub, TargetSpec: "h1", Forwards: []engine.ForwardSpec{zeroVal[engine.ForwardSpec]()}}),
			wantID: i18n.KeyMuxDaemonInvalidForward,
			wantZH: "Forwards[0] 无效",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, muxdaemon.ErrInvalidConfig) {
				t.Fatalf("期望 ErrInvalidConfig，实际=%v", tc.err)
			}
			if id, ok := domi18n.ErrorID(tc.err); !ok || id != tc.wantID {
				t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, tc.wantID)
			}
			if enLoc.RenderError(tc.err) != tc.err.Error() {
				t.Fatalf("en RenderError(%v) = %q != %q", tc.err, enLoc.RenderError(tc.err), tc.err.Error())
			}
			if zh := zhLoc.RenderError(tc.err); !strings.Contains(zh, tc.wantZH) {
				t.Fatalf("zh RenderError 缺少 %q: %q", tc.wantZH, zh)
			}
		})
	}
}

func TestRun_PublicTargetResolverAndFallbackBindOptions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	fwdSpec, err := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:8080", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}

	// 1. 客户端实现可选 ResolveTarget 且解析失败时，必须在拨号与启动主控/转发前失败关闭。
	resolveBoom := errors.New("target resolution boom")
	resStub := &resolvingDaemonClient{resolveErr: resolveBoom}
	if err := muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     resStub,
		TargetSpec: "deploy@example.internal",
		Forwards:   []engine.ForwardSpec{fwdSpec},
	}); !errors.Is(err, resolveBoom) {
		t.Fatalf("ResolveTarget 失败应直接返回，实际=%v", err)
	}
	if resStub.resolveCalls != 1 || resStub.masterCalls != 0 || len(resStub.seenFwdReqs) != 0 {
		t.Fatalf("ResolveTarget 失败后禁止启动主控或转发: resolve=%d master=%d fwds=%d",
			resStub.resolveCalls, resStub.masterCalls, len(resStub.seenFwdReqs))
	}

	// 2. 客户端未返回有效策略时退化从 CLIOptions 构造 Tier-1 BindOptions 并透传至 StartForwardRequest。
	mask, err := option.NewStreamLocalBindMask(0o177)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask: %v", err)
	}
	cliOpts := option.UnsetOptionLayer().
		WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterNo)).
		WithGatewayPorts(option.GatewayPortsYes).
		WithStreamLocalBindUnlink(true).
		WithStreamLocalBindMask(mask)
	fwdBoom := errors.New("bind failed")
	fbStub := &stubDaemonClient{startFwdErr: fwdBoom}
	if err := muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     fbStub,
		TargetSpec: "deploy@example.internal",
		CLIOptions: cliOpts,
		Forwards:   []engine.ForwardSpec{fwdSpec},
	}); !errors.Is(err, fwdBoom) {
		t.Fatalf("期望透传 StartForward 错误，实际=%v", err)
	}
	if len(fbStub.seenFwdReqs) != 1 {
		t.Fatalf("期望 1 次 StartForward 调用，实际=%d", len(fbStub.seenFwdReqs))
	}
	bo, hasBO := fbStub.seenFwdReqs[0].BindOptions.Get()
	gotMask, hasMask := bo.StreamLocalBindMask().Get()
	if !hasBO || bo.GatewayPorts() != option.GatewayPortsYes ||
		!bo.StreamLocalBindUnlink().OrElse(false) || !hasMask || gotMask.Value() != 0o177 {
		t.Fatalf("Tier-1 退化 BindOptions 未透传至 StartForwardRequest: has=%v bo=%+v", hasBO, bo)
	}
}
