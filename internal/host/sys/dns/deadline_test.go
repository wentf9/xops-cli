package dns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// laggedDeadlineContext 确定性模拟 netpoll 先于 context.WithTimeout 定时回调唤醒的竞态窗口：
// Deadline() 暴露真实截止时间，但 Err() 与 Done() 保持未置位（nil），
// 用于 100% 复现 netpoll 提前返回 i/o timeout 而 callerCtx.Err() 尚为 nil 的边界态。
type laggedDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c laggedDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c laggedDeadlineContext) Done() <-chan struct{}       { return nil }
func (c laggedDeadlineContext) Err() error                  { return nil }

type spyDeadlineSystemBackend struct {
	hits atomic.Int64
}

func (s *spyDeadlineSystemBackend) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	s.hits.Add(1)
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (s *spyDeadlineSystemBackend) LookupCNAME(_ context.Context, host string) (string, error) {
	s.hits.Add(1)
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

type spyDeadlineOperatorFS struct {
	calls atomic.Int64
}

func (s *spyDeadlineOperatorFS) WithOperatorRead(
	_ context.Context,
	_ pathalg.LocalSourcePath,
	_ pathalg.SymlinkPolicy,
	fn func(r ports.BoundedReadHandle, size int64) error,
) error {
	s.calls.Add(1)
	raw := []byte("# empty resolv.conf\n")
	return fn(bytes.NewReader(raw), int64(len(raw)))
}

type deadlineRaceFixture struct {
	res     *Resolver
	secHits *atomic.Int64
	sysSpy  *spyDeadlineSystemBackend
	opFS    *spyDeadlineOperatorFS
	okHost  netaddr.CanonicalHost
}

func newDeadlineRaceFixture(t *testing.T) (*deadlineRaceFixture, func()) {
	t.Helper()
	bhConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(blackhole): %v", err)
	}
	secAddr, secHits, stopSec := startSpyUDPListener(t)

	srvBH := mustParseTestServerSpec(t, bhConn.LocalAddr().String())
	srvSec := mustParseTestServerSpec(t, secAddr)
	sysSpy := &spyDeadlineSystemBackend{}
	opFS := &spyDeadlineOperatorFS{}
	longTO := algebraic.Some(algebraic.FromStdDuration(2 * time.Second))
	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{srvBH, srvSec},
		Timeout:          longTO,
		FallbackToSystem: true,
	})
	if err != nil {
		stopSec()
		_ = bhConn.Close()
		t.Fatalf("NewConfig: %v", err)
	}
	res, err := NewResolver(Spec{
		Config:            cfg,
		HasExplicitConfig: true,
		SystemBackend:     sysSpy,
		OperatorFS:        opFS,
	})
	if err != nil {
		stopSec()
		_ = bhConn.Close()
		t.Fatalf("NewResolver: %v", err)
	}
	okHost, err := netaddr.ParseCanonicalHost("ok.example")
	if err != nil {
		_ = res.Close()
		stopSec()
		_ = bhConn.Close()
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	cleanup := func() {
		_ = res.Close()
		stopSec()
		_ = bhConn.Close()
	}
	return &deadlineRaceFixture{
		res:     res,
		secHits: secHits,
		sysSpy:  sysSpy,
		opFS:    opFS,
		okHost:  okHost,
	}, cleanup
}

func mustParseTestServerSpec(t *testing.T, addr string) domdns.ServerSpec {
	t.Helper()
	srv, err := domdns.ParseServerSpec(addr)
	if err != nil {
		t.Fatalf("ParseServerSpec(%q): %v", addr, err)
	}
	return srv
}

func startSpyUDPListener(t *testing.T) (addr string, hits *atomic.Int64, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(spy): %v", err)
	}
	var cnt atomic.Int64
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewNursery(spy): %v", err)
	}
	_ = n.Go(func(context.Context) error {
		buf := make([]byte, 2048)
		for {
			if _, _, rErr := pc.ReadFrom(buf); rErr != nil {
				return nil
			}
			cnt.Add(1)
		}
	})
	return pc.LocalAddr().String(), &cnt, func() {
		_ = pc.Close()
		_ = n.Close()
	}
}

// TestCallerContextErrAndMapAttemptError_NetpollDeadlineRace 验证 callerContextErr 与 mapAttemptError
// 在 netpoll 抢先返回 i/o timeout 且 ctx.Err() 尚为 nil 的窗口下能准确区分调用方超时与单次尝试超时。
func TestCallerContextErrAndMapAttemptError_NetpollDeadlineRace(t *testing.T) {
	netTimeoutErr := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	past := time.Now().Add(-time.Millisecond)
	future := time.Now().Add(time.Minute)

	t.Run("outer_lagged_deadline_returns_deadline_exceeded", func(t *testing.T) {
		assertOuterLaggedDeadlineMapped(t, past, netTimeoutErr)
	})
	t.Run("explicit_cancel_takes_precedence_over_deadline", func(t *testing.T) {
		base, cancel := context.WithDeadline(context.Background(), future)
		cancel()
		if got := callerContextErr(base); !errors.Is(got, context.Canceled) {
			t.Fatalf("已显式取消的 ctx 应返回 Canceled，实际=%v", got)
		}
	})
	t.Run("outer_future_deadline_and_try_expired_returns_dial_failed", func(t *testing.T) {
		outerCtx := laggedDeadlineContext{Context: context.Background(), deadline: future}
		tryCtx := laggedDeadlineContext{Context: outerCtx, deadline: past}
		assertSingleAttemptTimeoutMapped(t, outerCtx, tryCtx, netTimeoutErr)
	})
	t.Run("outer_no_deadline_and_try_expired_returns_dial_failed", func(t *testing.T) {
		outerCtx := context.Background()
		tryCtx := laggedDeadlineContext{Context: outerCtx, deadline: past}
		assertSingleAttemptTimeoutMapped(t, outerCtx, tryCtx, netTimeoutErr)
	})
}

func assertOuterLaggedDeadlineMapped(t *testing.T, past time.Time, netTimeoutErr error) {
	t.Helper()
	outerCtx := laggedDeadlineContext{Context: context.Background(), deadline: past}
	tryCtx := laggedDeadlineContext{Context: outerCtx, deadline: past}
	if got := callerContextErr(outerCtx); !errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("callerContextErr(past) = %v, 期望 context.DeadlineExceeded", got)
	}
	if got := mapAttemptError(outerCtx, tryCtx, netTimeoutErr); !errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("外层截止时间已过应返回 DeadlineExceeded，实际=%v", got)
	}
	if got := mapCancelOrErr(outerCtx, netTimeoutErr); !errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("mapCancelOrErr(past) = %v, 期望 context.DeadlineExceeded", got)
	}
}

func assertSingleAttemptTimeoutMapped(t *testing.T, outerCtx, tryCtx context.Context, netTimeoutErr error) {
	t.Helper()
	if got := callerContextErr(outerCtx); got != nil {
		t.Fatalf("未过期的外层 ctx 不应报错，实际=%v", got)
	}
	got := mapAttemptError(outerCtx, tryCtx, netTimeoutErr)
	if !errors.Is(got, ports.ErrDialFailed) || errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("仅单次尝试超时应返回非 DeadlineExceeded 的 ErrDialFailed，实际=%v", got)
	}
}

// TestResolver_NetpollAheadOfContextTimer_NeverFailsOverOrFallsBack 确定性验证：
// 当 netpoll 在调用方截止时间先于 context.WithTimeout 回调唤醒返回 i/o timeout 时，
// LookupIP（单/双栈）、LookupCNAME 与 LookupSSHFP 一律立即返回 context.DeadlineExceeded，
// 严禁探测备选上游服务器或回落至 SystemBackend / OperatorReadFS。
func TestResolver_NetpollAheadOfContextTimer_NeverFailsOverOrFallsBack(t *testing.T) {
	defer goleak.VerifyNone(t)

	fx, cleanup := newDeadlineRaceFixture(t)
	defer cleanup()

	cases := []struct {
		name  string
		delay time.Duration
		call  func(context.Context) error
	}{
		{
			name:  "LookupIP_inet_netpoll_ahead",
			delay: 40 * time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupIP(ctx, "ok.example", option.AddressFamilyInet)
				return err
			},
		},
		{
			name:  "LookupIP_dual_family_netpoll_ahead",
			delay: 40 * time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupIP(ctx, "ok.example", option.AddressFamilyAny)
				return err
			},
		},
		{
			name:  "LookupCNAME_netpoll_ahead",
			delay: 40 * time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupCNAME(ctx, "alias.example")
				return err
			},
		},
		{
			name:  "LookupSSHFP_netpoll_ahead",
			delay: 40 * time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupSSHFP(ctx, fx.okHost)
				return err
			},
		},
		{
			name:  "already_expired_LookupIP_short_circuits",
			delay: -time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupIP(ctx, "ok.example", option.AddressFamilyInet)
				return err
			},
		},
		{
			name:  "already_expired_LookupCNAME_short_circuits",
			delay: -time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupCNAME(ctx, "alias.example")
				return err
			},
		},
		{
			name:  "already_expired_LookupSSHFP_short_circuits",
			delay: -time.Millisecond,
			call: func(ctx context.Context) error {
				_, err := fx.res.LookupSSHFP(ctx, fx.okHost)
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := laggedDeadlineContext{Context: context.Background(), deadline: time.Now().Add(tc.delay)}
			if err := tc.call(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s 期望 context.DeadlineExceeded，实际=%v", tc.name, err)
			}
			assertZeroSecondaryAndSystemFallback(t, fx)
		})
	}
}

func assertZeroSecondaryAndSystemFallback(t *testing.T, fx *deadlineRaceFixture) {
	t.Helper()
	if fx.secHits.Load() != 0 || fx.sysSpy.hits.Load() != 0 || fx.opFS.calls.Load() != 0 {
		t.Fatalf("调用方截止后不应产生备选上游或系统 DNS 回退探测: sec=%d sys=%d opFS=%d",
			fx.secHits.Load(), fx.sysSpy.hits.Load(), fx.opFS.calls.Load())
	}
}
