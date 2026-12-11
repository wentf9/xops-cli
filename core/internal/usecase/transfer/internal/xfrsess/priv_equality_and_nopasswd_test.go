package xfrsess_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

type noPasswdWipeCheckPrivRFS struct {
	clk          *sim.SimClock
	wipedOnReady atomic.Bool
}

func (n *noPasswdWipeCheckPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox, fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return n.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

func (n *noPasswdWipeCheckPrivRFS) WithPrivilegedRemoteFSOnReady(
	ctx context.Context, _ ports.SessionOpener, _ ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox, onReady func(bool), fn func(context.Context, ports.RemoteFSPort) error,
) error {
	if onReady != nil {
		onReady(false)
	}
	if password != nil && !password.IsValid() && password.IsWiped() {
		n.wipedOnReady.Store(true)
	}
	rfs := sim.NewSimRemoteFS(n.clk)
	defer func() { _ = rfs.Close() }()
	return fn(ctx, rfs)
}

func (n *noPasswdWipeCheckPrivRFS) OpenPrivilegedRemoteFS(
	ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return n.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (n *noPasswdWipeCheckPrivRFS) OpenPrivilegedRemoteFSOnReady(
	_ context.Context, _ ports.SessionOpener, _ ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox, onReady func(bool),
) (ports.RemoteFSPort, error) {
	if onReady != nil {
		onReady(false)
	}
	if password != nil && !password.IsValid() && password.IsWiped() {
		n.wipedOnReady.Store(true)
	}
	return sim.NewSimRemoteFS(n.clk), nil
}

func TestTransferPrivilege_EqualNoPasswdZeroBoxAndOrphanNoneGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())

	t.Run("Equal_DistinguishesAutoVsExplicitSudo", func(t *testing.T) {
		assertTransferPrivilegeEquality(t, ctx, clk)
	})
	t.Run("NoPasswd_WipesBoxImmediatelyAndNeverFiresVerifiedHook", func(t *testing.T) {
		assertSFTPNoPasswdWipesAndSkipsHook(t, ctx, clk)
	})
	t.Run("OpenRemoteFSOnLeaseWithProbe_ZeroesBoxForDoasNoPass", func(t *testing.T) {
		assertOpenRemoteFSOnLeaseZeroesDoasNoPassBox(t, ctx, clk)
	})
	t.Run("PolicyNone_RejectsAllOrphanModifiers", func(t *testing.T) {
		assertTransferPolicyNoneRejectsOrphans(t, clk)
	})
}

func assertTransferPrivilegeEquality(t *testing.T, ctx context.Context, clk *sim.SimClock) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: &recordingPrivRFS{clk: clk}}
	resSudo, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol)})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege(sudo): %v", err)
	}
	resAuto, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{Policy: algebraic.Some(autoPol)})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege(auto): %v", err)
	}
	if resSudo.Equal(resAuto) || resAuto.Equal(resSudo) {
		t.Fatal("ResolvedTransferPrivilege.Equal 必须区分 auto 与显式 sudo")
	}
	if !resSudo.Equal(resSudo) || !resAuto.Equal(resAuto) {
		t.Fatal("ResolvedTransferPrivilege.Equal 必须满足自反性")
	}
	conn := newStubPinnedConn(t, clk)
	pl := mustTestPlan(t)
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest: pl.PlanDigest(), PinnedConn: conn, RevokeCtx: ctx, Clock: clk,
		RFS: sim.NewSimRemoteFS(clk), Privilege: resAuto, PrivRemoteFS: pp.PrivRemoteFS,
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()
	if !res.MatchesPlanAndPrivilege(pl.PlanDigest(), resAuto) {
		t.Fatal("MatchesPlanAndPrivilege 应匹配相同的 auto 规格")
	}
	if res.MatchesPlanAndPrivilege(pl.PlanDigest(), resSudo) {
		t.Fatal("MatchesPlanAndPrivilege 不得将 auto 常驻会话误匹配为显式 sudo")
	}
}

func assertSFTPNoPasswdWipesAndSkipsHook(t *testing.T, ctx context.Context, clk *sim.SimClock) {
	t.Helper()
	rng := sim.NewSeededRand(6161)
	conn := newStubPinnedConn(t, clk)
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: singleConnDialer{conn: conn}, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	pl := mustTestPlan(t)
	hop, _ := pl.Target()
	noPassRFS := &noPasswdWipeCheckPrivRFS{clk: clk}
	ui := sim.NewSimInteractionPort(true)
	hook := &spyVerifiedPrivHook{}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: noPassRFS, Interaction: ui, VerifiedPrivilegeHook: hook}
	resolved, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{
		Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce,
	})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}

	ui.SetReplies("", []byte("unsubmitted-pw"))
	execRes := xfrcore.WithResolvedRemoteFSPolicy(ctx, p, pp, pl, resolved, "node-np", false, func(context.Context, ports.RemoteFSPort) error {
		return nil
	})
	if execRes.Err != nil || !noPassRFS.wipedOnReady.Load() || hook.calls.Load() != 0 {
		t.Fatalf("WithResolvedRemoteFSPolicy(NOPASSWD) 失配: err=%v wiped=%v hooks=%d",
			execRes.Err, noPassRFS.wipedOnReady.Load(), hook.calls.Load())
	}

	noPassRFS.wipedOnReady.Store(false)
	var openHooks atomic.Int32
	boundSpec, err := plan.BindPlanTarget(pl, hop.NodeID(), security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "sftp", Action: "open_session",
	})
	if err != nil {
		t.Fatalf("BindPlanTarget: %v", err)
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	ui.SetReplies("", []byte("unsubmitted-pw"))
	lease, err := xfrsess.Open(ctx, p, pp, clk, binding, xfrsess.OpenParams{
		Plan: pl, TargetHop: hop, NodeID: hop.NodeID(), Privilege: resolved,
		OnVerifiedSecret: func(context.Context, ports.PrivilegeMethod, *secret.SecretBox) error {
			openHooks.Add(1)
			return nil
		},
	})
	if err != nil || !lease.IsValid() {
		t.Fatalf("xfrsess.Open(NOPASSWD) 失败: valid=%v err=%v", lease.IsValid(), err)
	}
	defer func() { _ = pool.ReleaseHandle[plan.KindSession](p, lease.Handle()) }()
	if !noPassRFS.wipedOnReady.Load() || openHooks.Load() != 0 {
		t.Fatalf("xfrsess.Open(NOPASSWD) 失配: wiped=%v hooks=%d", noPassRFS.wipedOnReady.Load(), openHooks.Load())
	}
}

func assertOpenRemoteFSOnLeaseZeroesDoasNoPassBox(t *testing.T, ctx context.Context, clk *sim.SimClock) {
	t.Helper()
	rng := sim.NewSeededRand(7272)
	conn := &probingPinnedConn{
		stubPinnedConn: newStubPinnedConn(t, clk),
		probeStdout:    "XOPS_PRIV=doas_nopass\n",
	}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: probeConnDialer{conn: conn}, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	pl := mustTestPlan(t)
	recRFS := &recordingPrivRFS{clk: clk}
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: recRFS}
	resolved, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{UseNodeDefault: true})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}
	err = secret.WithBytes([]byte("do-not-forward"), func(box *secret.SecretBox) error {
		return p.WithLease(ctx, pl, func(leaseCtx context.Context, lease *pool.Lease) error {
			return xfrcore.OpenRemoteFSOnLeaseWithProbe(
				leaseCtx, recRFS, fixedDialectProber{dialect: execution.DialectPOSIX}, lease, resolved, box,
				func(context.Context, ports.RemoteFSPort) error { return nil },
			)
		})
	})
	if err != nil {
		t.Fatalf("OpenRemoteFSOnLeaseWithProbe(doas_nopass) 失败: %v", err)
	}
	if recRFS.sawSecret.Load() {
		t.Fatal("OpenRemoteFSOnLeaseWithProbe 在 doas_nopass 非交互路径不得向下层传递非 nil SecretBox")
	}
}

func assertTransferPolicyNoneRejectsOrphans(t *testing.T, clk *sim.SimClock) {
	t.Helper()
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	userOps, _ := option.ParseUsername("ops")
	sftpBin, _ := pathalg.ParseRemotePath("/usr/libexec/sftp-server")
	ref, _ := secret.ParseRef("offline/pw")
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: &recordingPrivRFS{clk: clk}}
	for _, tc := range []struct {
		name string
		opts xfrcore.PrivilegeOptions
	}{
		{"target_user", xfrcore.PrivilegeOptions{Policy: algebraic.Some(nonePol), TargetUser: algebraic.Some(userOps)}},
		{"timeout", xfrcore.PrivilegeOptions{Policy: algebraic.Some(nonePol), Timeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second))}},
		{"sftp_server", xfrcore.PrivilegeOptions{Policy: algebraic.Some(nonePol), SFTPServerPath: algebraic.Some(sftpBin)}},
		{"password_ref", xfrcore.PrivilegeOptions{Policy: algebraic.Some(nonePol), PasswordRef: algebraic.Some(ref)}},
		{"prompt_force", xfrcore.PrivilegeOptions{Policy: algebraic.Some(nonePol), PromptMode: ports.PrivilegePromptForce}},
	} {
		if _, err := xfrcore.ResolveTransferPrivilege(pp, tc.opts); !errors.Is(err, xfrcore.ErrInvalidRequest) {
			t.Fatalf("Policy=none + %s 期望 ErrInvalidRequest，实际=%v", tc.name, err)
		}
	}
}
