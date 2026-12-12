package ports_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

type bareMuxStub struct {
	serveCalled bool
}

func (s *bareMuxStub) Probe(context.Context, pathalg.LocalSourcePath) (out ports.MuxControlResponse, err error) {
	return out, ports.ErrUnsupported
}
func (s *bareMuxStub) Control(context.Context, ports.MuxControlRequest) (out ports.MuxControlResponse, err error) {
	return out, ports.ErrUnsupported
}
func (s *bareMuxStub) DialMux(context.Context, pathalg.LocalSourcePath, plan.HopDigest, netaddr.Endpoint) (ports.TransportConn, error) {
	return nil, ports.ErrUnsupported
}
func (s *bareMuxStub) OpenProxy(context.Context, pathalg.LocalSourcePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (s *bareMuxStub) Serve(context.Context, net.Listener, ports.TransportConn, ports.ForwarderPort) error {
	s.serveCalled = true
	return nil
}
func (s *bareMuxStub) WithListener(context.Context, pathalg.LocalSourcePath, func(net.Listener) error) error {
	return ports.ErrUnsupported
}

type optsMuxStub struct {
	bareMuxStub
	gotOpts ports.MuxServeOptions
}

func (s *optsMuxStub) ServeWithOptions(_ context.Context, _ net.Listener, _ ports.TransportConn, _ ports.ForwarderPort, opts ports.MuxServeOptions) error {
	s.gotOpts = opts
	return nil
}

func TestMuxServeOptionsAndServeHelper(t *testing.T) {
	var zero ports.MuxServeOptions
	if zero.IsValid() || !zero.IsZero() || zero.HopCount() != 0 || zero.ForwardAgentEnabled() ||
		zero.ForwardX11Enabled() || zero.ForwardX11Trusted() || zero.DisallowNativeMux() || zero.Equal(zero) {
		t.Fatalf("零值 MuxServeOptions 须 fail-closed 无效: %+v", zero)
	}
	def := ports.DefaultMuxServeOptions()
	if norm, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{}); err != nil || !norm.Equal(def) || norm.HopCount() != 1 {
		t.Fatalf("HopCount=0 应归一为 1 且等价默认选项: (%+v, %v)", norm, err)
	}
	fb, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
	})
	full := buildFullMuxServeOptions(t, def, fb)
	verifyMuxServeOptionsInvalidSpecs(t)
	verifyServeMuxWithOptionsHelper(t, def, full, fb, zero)
}

func buildFullMuxServeOptions(t *testing.T, def ports.MuxServeOptions, fb ports.ForwardBindOptions) ports.MuxServeOptions {
	t.Helper()
	host, _ := netaddr.ParseCanonicalHost("10.0.0.1")
	ep, _ := netaddr.NewEndpoint(host, 22)
	user, _ := option.ParseUsername("ops")
	ag, _ := inventory.ParseAgentSpec("/run/custom-agent.sock")
	persist, _ := option.TimeoutControlPersist(algebraic.FromStdDuration(30 * time.Second))
	full, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:              "prod-web-01",
		Endpoint:            ep,
		PlanDigest:          algebraic.Some(plan.PlanDigestFromSHA256([32]byte{1, 2, 3})),
		User:                algebraic.Some(user),
		HopCount:            3,
		Persist:             persist,
		ForwardAgentEnabled: true,
		ForwardAgentBound:   algebraic.Some(ag),
		ForwardX11Enabled:   true,
		ForwardX11Trusted:   true,
		DisallowNativeMux:   true,
		ForwardBindOptions:  algebraic.Some(fb),
	})
	if err != nil || !full.IsValid() || full.NodeID() != "prod-web-01" || !full.Endpoint().Equal(ep) || full.HopCount() != 3 ||
		!full.ForwardAgentEnabled() || !full.ForwardX11Enabled() || !full.ForwardX11Trusted() || !full.DisallowNativeMux() {
		t.Fatalf("完整 MuxServeOptions 构造失败: (%+v, %v)", full, err)
	}
	untrustedX11, uErr := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		ForwardX11Enabled: true,
		ForwardX11Trusted: false,
	})
	if uErr != nil || !untrustedX11.IsValid() || !untrustedX11.ForwardX11Enabled() || untrustedX11.ForwardX11Trusted() || untrustedX11.Equal(def) {
		t.Fatalf("untrusted X11 MuxServeOptions 构造失败: (%+v, %v)", untrustedX11, uErr)
	}
	if !full.Equal(full) || full.Equal(def) {
		t.Fatal("MuxServeOptions.Equal 语义异常")
	}
	return full
}

func verifyMuxServeOptionsInvalidSpecs(t *testing.T) {
	t.Helper()
	ag, _ := inventory.ParseAgentSpec("/run/custom-agent.sock")
	agNone, _ := inventory.ParseAgentSpec("none")
	var (
		zeroAg   inventory.AgentSpec
		zeroPD   plan.PlanDigest
		zeroUser option.Username
		zeroFB   ports.ForwardBindOptions
		zeroTB   plan.TargetPolicyBinding
	)
	host, _ := netaddr.ParseCanonicalHost("10.0.0.1")
	ep, _ := netaddr.NewEndpoint(host, 22)
	uOps, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()
	pol, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	hop, _ := plan.NewHopSpecFromAuth(0, "prod-web-01", uOps, auth, pol)
	validTB, _ := plan.DeriveTargetPolicyBindingFromHop("prod-web-01", hop)
	if fromTB, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{TargetBinding: algebraic.Some(validTB)}); err != nil ||
		fromTB.NodeID() != "prod-web-01" || !fromTB.TargetBinding().OrElse(zeroTB).Equal(validTB) {
		t.Fatalf("TargetBinding 自动回填 NodeID 失配: opts=%+v err=%v", fromTB, err)
	}
	badSpecs := []ports.MuxServeOptionsSpec{
		{ForwardAgentEnabled: false, ForwardAgentBound: algebraic.Some(ag)},
		{ForwardAgentEnabled: true, ForwardAgentBound: algebraic.Some(agNone)},
		{ForwardAgentEnabled: true, ForwardAgentBound: algebraic.Some(zeroAg)},
		{ForwardX11Enabled: false, ForwardX11Trusted: true},
		{HopCount: 65},
		{NodeID: "bad node id"},
		{TargetBinding: algebraic.Some(zeroTB)},
		{NodeID: "other-node", TargetBinding: algebraic.Some(validTB)},
		{PlanDigest: algebraic.Some(zeroPD)},
		{User: algebraic.Some(zeroUser)},
		{ForwardBindOptions: algebraic.Some(zeroFB)},
	}
	for i, sp := range badSpecs {
		if _, bErr := ports.NewMuxServeOptions(sp); !errors.Is(bErr, ports.ErrInvalidArgument) {
			t.Fatalf("非法 MuxServeOptionsSpec #%d 期望 ErrInvalidArgument，实际 %v", i, bErr)
		}
	}
}

func verifyServeMuxWithOptionsHelper(t *testing.T, def, full ports.MuxServeOptions, fb ports.ForwardBindOptions, zero ports.MuxServeOptions) {
	t.Helper()
	ctx := context.Background()
	var nilCtx context.Context
	bare := &bareMuxStub{}
	if sErr := ports.ServeMuxWithOptions(nilCtx, bare, nil, nil, nil, def); !errors.Is(sErr, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际 %v", sErr)
	}
	if sErr := ports.ServeMuxWithOptions(ctx, nil, nil, nil, nil, def); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("nil mux 期望 ErrInvalidArgument，实际 %v", sErr)
	}
	if sErr := ports.ServeMuxWithOptions(ctx, bare, nil, nil, nil, zero); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("零值 opts 期望 ErrInvalidArgument，实际 %v", sErr)
	}
	if sErr := ports.ServeMuxWithOptions(ctx, bare, nil, nil, nil, def); sErr != nil || !bare.serveCalled {
		t.Fatalf("无安全约束降级 Serve 失败: err=%v called=%v", sErr, bare.serveCalled)
	}
	disallowOpts, _ := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{DisallowNativeMux: true})
	fbOpts, _ := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{ForwardBindOptions: algebraic.Some(fb)})
	for _, strict := range []ports.MuxServeOptions{disallowOpts, fbOpts} {
		if sErr := ports.ServeMuxWithOptions(ctx, bare, nil, nil, nil, strict); !errors.Is(sErr, ports.ErrUnsupported) {
			t.Fatalf("含安全约束降级须返回 ErrUnsupported，实际 %v", sErr)
		}
	}
	rich := &optsMuxStub{}
	if sErr := ports.ServeMuxWithOptions(ctx, rich, nil, nil, nil, full); sErr != nil || !rich.gotOpts.Equal(full) {
		t.Fatalf("MuxServeOptionsPort 委派失败: err=%v got=%+v", sErr, rich.gotOpts)
	}
}

func TestForwardBindOptions_ConfineUnixRoot(t *testing.T) {
	for _, raw := range []string{"/var/lib/xops/sandbox", `C:\xops\sandbox`} {
		assertValidConfineUnixRoot(t, raw)
	}
	assertInvalidConfineUnixRoots(t)
}

func assertValidConfineUnixRoot(t *testing.T, rawDir string) {
	t.Helper()
	root, err := pathalg.ParseLocalDir(rawDir)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", rawDir, err)
	}
	opts, oErr := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		ConfineUnixRoot:       algebraic.Some(root),
	})
	if oErr != nil || !opts.IsValid() {
		t.Fatalf("合法 ConfineUnixRoot(%s) 构造失败: %v", root, oErr)
	}
	if gotRoot, ok := opts.ConfineUnixRoot().Get(); !ok || !gotRoot.Equal(root) {
		t.Fatalf("ConfineUnixRoot 访问器不匹配: got=%v want=%v", gotRoot, root)
	}
	raw, mErr := jsonv2.Marshal(opts, jsonv2.Deterministic(true))
	if mErr != nil {
		t.Fatalf("Marshal(ForwardBindOptions): %v", mErr)
	}
	var round ports.ForwardBindOptions
	if uErr := jsonv2.Unmarshal(raw, &round); uErr != nil || !round.Equal(opts) || opts.Equal(ports.DefaultForwardBindOptions()) {
		t.Fatalf("Unmarshal(ForwardBindOptions) 失败: err=%v round=%+v", uErr, round)
	}
}

func assertInvalidConfineUnixRoots(t *testing.T) {
	t.Helper()
	for _, badRaw := range []string{"/", ".", "relative/sub", `C:\`} {
		dir, pErr := pathalg.ParseLocalDir(badRaw)
		if pErr != nil {
			t.Fatalf("ParseLocalDir(%q) 应先通过词法解析: %v", badRaw, pErr)
		}
		if _, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{ConfineUnixRoot: algebraic.Some(dir)}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("ConfineUnixRoot(%q) 应返回 ErrInvalidArgument，实际 %v", badRaw, err)
		}
	}
	var zeroDir pathalg.LocalDir
	if _, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{ConfineUnixRoot: algebraic.Some(zeroDir)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 LocalDir 应返回 ErrInvalidArgument，实际 %v", err)
	}
}
