package xfrrelay

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type relayWipePrivRFS struct {
	clk       *sim.SimClock
	srcUser   string
	dstUser   string
	wantSrcPW string
	wantDstPW string

	mu                   sync.Mutex
	events               []string
	srcOpenCount         int
	dstOpenCount         int
	srcValidAfterReady   []bool
	srcWipedAfterFn      []bool
	dstValidBeforeReady  []bool
	dstWipedAfterReady   []bool
	dstRequiredFirstOnce atomic.Bool
}

//xops:syncclosure
func (r *relayWipePrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox, fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return r.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

//xops:syncclosure
func (r *relayWipePrivRFS) WithPrivilegedRemoteFSOnReady(
	ctx context.Context, _ ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox, onReady func(secretSubmitted bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	u, _ := req.TargetUser().Get()
	if u.String() == r.srcUser {
		return r.handleSrc(ctx, password, onReady, fn)
	}
	return r.handleDst(ctx, password, onReady, fn)
}

func (*relayWipePrivRFS) OpenPrivilegedRemoteFS(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}

func (*relayWipePrivRFS) OpenPrivilegedRemoteFSOnReady(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox, func(bool),
) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}

//xops:syncclosure
func (r *relayWipePrivRFS) handleSrc(
	ctx context.Context,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	r.mu.Lock()
	r.srcOpenCount++
	r.events = append(r.events, "src_open")
	r.mu.Unlock()
	if err := verifyRelayPassword(password, r.wantSrcPW); err != nil {
		return err
	}
	if onReady != nil {
		onReady(true)
	}
	validAfterReady := password != nil && password.IsValid() && !password.IsWiped()
	r.mu.Lock()
	r.srcValidAfterReady = append(r.srcValidAfterReady, validAfterReady)
	r.mu.Unlock()

	rfs := sim.NewSimRemoteFS(r.clk)
	defer func() { _ = rfs.Close() }()
	err := fn(ctx, rfs)
	wipedAfterFn := password != nil && !password.IsValid() && password.IsWiped()
	r.mu.Lock()
	r.srcWipedAfterFn = append(r.srcWipedAfterFn, wipedAfterFn)
	r.mu.Unlock()
	return err
}

//xops:syncclosure
func (r *relayWipePrivRFS) handleDst(
	ctx context.Context,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	r.mu.Lock()
	r.dstOpenCount++
	r.events = append(r.events, "dst_open")
	r.mu.Unlock()
	if password == nil {
		r.dstRequiredFirstOnce.Store(true)
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	if err := verifyRelayPassword(password, r.wantDstPW); err != nil {
		return err
	}
	validBefore := password.IsValid() && !password.IsWiped()
	if onReady != nil {
		onReady(true)
	}
	wipedAfter := !password.IsValid() && password.IsWiped()
	r.mu.Lock()
	r.dstValidBeforeReady = append(r.dstValidBeforeReady, validBefore)
	r.dstWipedAfterReady = append(r.dstWipedAfterReady, wipedAfter)
	r.mu.Unlock()

	rfs := sim.NewSimRemoteFS(r.clk)
	defer func() { _ = rfs.Close() }()
	return fn(ctx, rfs)
}

func verifyRelayPassword(
	//xops:borrowed
	password *secret.SecretBox,
	want string,
) error {
	if password == nil {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	if !password.IsValid() || password.IsWiped() {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	var matched bool
	_ = secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
		matched = password.Equal(wantBox)
		return nil
	})
	if !matched {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	return nil
}

func mustRelayPlan(t *testing.T, nodeID, host string) plan.SealedConnectionPlan {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nodeID, u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return cp
}

func mustRelayResolvedPriv(
	t *testing.T,
	pp xfrcore.PrivilegePorts,
	user string,
	promptMode ports.PrivilegePromptMode,
) xfrcore.ResolvedTransferPrivilege {
	t.Helper()
	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	tu, err := option.ParseUsername(user)
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	res, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{
		Policy:     algebraic.Some(sudoPol),
		TargetUser: algebraic.Some(tu),
		PromptMode: promptMode,
	})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}
	return res
}

type queuedRelayInteraction struct {
	mu       sync.Mutex
	secrets  []string
	subjects []string
	prompts  []string
}

func (*queuedRelayInteraction) CanInteract() bool { return true }
func (*queuedRelayInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*queuedRelayInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
//xops:borrowed
func (q *queuedRelayInteraction) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	q.mu.Lock()
	q.subjects = append(q.subjects, req.Subject())
	q.prompts = append(q.prompts, req.Prompt())
	if len(q.secrets) == 0 {
		q.mu.Unlock()
		return ports.ErrInteractionCanceled
	}
	pw := q.secrets[0]
	q.secrets = q.secrets[1:]
	q.mu.Unlock()
	return secret.WithBytes([]byte(pw), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func TestWithRelayRemoteFS_EarlyWipeAndDstRetryPreservesSrcSecret(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(9701)
	dialer := sim.NewSimDialer(clk, rng)
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	srcPlan := mustRelayPlan(t, "relay-src", "198.51.100.71")
	dstPlan := mustRelayPlan(t, "relay-dst", "198.51.100.72")
	rfsPort := &relayWipePrivRFS{
		clk: clk, srcUser: "srcops", dstUser: "dstops",
		wantSrcPW: "src-secret-pw", wantDstPW: "dst-secret-pw",
	}
	ui := &queuedRelayInteraction{secrets: []string{"src-secret-pw", "dst-secret-pw"}}
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: rfsPort, Interaction: ui}

	srcPriv := mustRelayResolvedPriv(t, pp, "srcops", ports.PrivilegePromptForce)
	dstPriv := mustRelayResolvedPriv(t, pp, "dstops", ports.PrivilegePromptOnDemand)
	req := RelayRemoteTransferRequest{SrcPlan: srcPlan, SrcNodeID: "relay-src", DstPlan: dstPlan, DstNodeID: "relay-dst"}
	prep := PreparedRelay{SrcNodeID: "relay-src", DstNodeID: "relay-dst", SrcPriv: srcPriv, DstPriv: dstPriv}

	var fnCalls int
	err = WithRelayRemoteFS(ctx, p, pp, req, prep, func(context.Context, ports.RemoteFSPort, ports.RemoteFSPort) error {
		fnCalls++
		return nil
	})
	if err != nil {
		t.Fatalf("WithRelayRemoteFS(dst retry with prompted src) 失败: %v", err)
	}
	if fnCalls != 1 || !rfsPort.dstRequiredFirstOnce.Load() {
		t.Fatalf("期望 dst 首轮缺密重试后单次进入 fn: fnCalls=%d dstFirstReq=%v", fnCalls, rfsPort.dstRequiredFirstOnce.Load())
	}
	if rfsPort.srcOpenCount != 2 || rfsPort.dstOpenCount != 2 {
		t.Fatalf("期望 src/dst 各打开 2 次，实际 src=%d dst=%d", rfsPort.srcOpenCount, rfsPort.dstOpenCount)
	}
	if !slices.Equal(rfsPort.srcValidAfterReady, []bool{true, true}) {
		t.Fatalf("src READY 回调不得提前零化 srcPass，实际 srcValidAfterReady=%v", rfsPort.srcValidAfterReady)
	}
	if !slices.Equal(rfsPort.srcWipedAfterFn, []bool{false, true}) {
		t.Fatalf("首轮 dst 失败时 srcPass 须保持有效，次轮流转进入 fn 前须零化: srcWipedAfterFn=%v", rfsPort.srcWipedAfterFn)
	}
	if !slices.Equal(rfsPort.dstValidBeforeReady, []bool{true}) || !slices.Equal(rfsPort.dstWipedAfterReady, []bool{true}) {
		t.Fatalf("dst READY 瞬间须即刻零化 dstPass: validBefore=%v wipedAfter=%v",
			rfsPort.dstValidBeforeReady, rfsPort.dstWipedAfterReady)
	}

	if !slices.Equal(ui.subjects, []string{"ops@198.51.100.71:22", "ops@198.51.100.72:22"}) {
		t.Fatalf("弹窗顺序应严格为 src -> dst，实际=%v", ui.subjects)
	}
	assertRelayPairOnReadyOrderBeforeStreamFn(t, ctx, p, clk, req, prep)
}

func makeRelayOrderOnReady(t *testing.T, label string, order *[]string) func(ports.PrivilegeMethod, bool) {
	t.Helper()
	return func(m ports.PrivilegeMethod, submitted bool) {
		if m != ports.PrivilegeMethodSudo || !submitted {
			t.Fatalf("%s OnPrivReady 参数失配: method=%v submitted=%v", label, m, submitted)
		}
		*order = append(*order, label)
	}
}

func assertRelayPairOnReadyOrderBeforeStreamFn(
	t *testing.T,
	ctx context.Context,
	p *pool.Pool,
	clk *sim.SimClock,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
) {
	t.Helper()
	rfsPort := &relayWipePrivRFS{
		clk: clk, srcUser: "srcops", dstUser: "dstops",
		wantSrcPW: "src-secret-pw", wantDstPW: "dst-secret-pw",
	}
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: rfsPort}
	var order []string
	var enteredFn bool
	srcIn := privpass.AttemptInput{OnPrivReady: makeRelayOrderOnReady(t, "src_on_ready", &order)}
	dstIn := privpass.AttemptInput{OnPrivReady: makeRelayOrderOnReady(t, "dst_on_ready", &order)}
	err := secret.WithBytes([]byte("src-secret-pw"), func(srcBox *secret.SecretBox) error {
		return secret.WithBytes([]byte("dst-secret-pw"), func(dstBox *secret.SecretBox) error {
			openedSrc, pairErr := openRelayPairInLease(ctx, p, pp, req, prep, srcBox, srcIn, dstBox, dstIn, &enteredFn,
				func(context.Context, ports.RemoteFSPort, ports.RemoteFSPort) error {
					order = append(order, "stream_fn")
					return nil
				},
			)
			if !openedSrc || !enteredFn {
				t.Fatalf("期望 openedSrc=true enteredFn=true，实际 openedSrc=%v enteredFn=%v", openedSrc, enteredFn)
			}
			return pairErr
		})
	})
	if err != nil {
		t.Fatalf("openRelayPairInLease 失败: %v", err)
	}
	wantOrder := []string{"dst_on_ready", "src_on_ready", "stream_fn"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("双端 OnPrivReady 必须在 stream_fn 之前按序触发: got=%v want=%v", order, wantOrder)
	}
}

func TestCanonicalizeDeferredGroup_UsesActualNodeNamesInPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	idA, _ := inventory.ParseNodeID("node-1111aaaa")
	idB, _ := inventory.ParseNodeID("node-2222bbbb")
	targets := []PreparedBatchTarget{
		{NodeID: idA, Plan: mustRelayPlan(t, "node-1111aaaa", "198.51.100.81"), Priv: xfrcore.ResolvedTransferPrivilege{MethodLabel: "sudo"}},
		{NodeID: idB, Plan: mustRelayPlan(t, "node-2222bbbb", "198.51.100.82"), Priv: xfrcore.ResolvedTransferPrivilege{MethodLabel: "sudo"}},
	}

	dst, err := pathalg.ParseRemotePath("/etc/app.conf")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}

	uiSingle := &queuedRelayInteraction{}
	err = canonicalizeDeferredGroup(ctx, nil, xfrcore.PrivilegePorts{Interaction: uiSingle}, dst, targets, []DeferredBatchTarget{
		{Idx: 1, MethodLabel: "sudo", Group: privpass.PromptGroupUser},
	}, "", nil, remotecanon.Sentinels{})
	if !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("期望 ErrInteractionCanceled，实际=%v", err)
	}
	if !slices.Equal(uiSingle.subjects, []string{"ops@198.51.100.82:22"}) || !slices.Equal(uiSingle.prompts, []string{"Enter sudo password for ops@198.51.100.82:22"}) {
		t.Fatalf("单节点规范化弹窗应显示 user@host:port: subjects=%q prompts=%q", uiSingle.subjects, uiSingle.prompts)
	}

	uiMulti := &queuedRelayInteraction{}
	err = canonicalizeDeferredGroup(ctx, nil, xfrcore.PrivilegePorts{Interaction: uiMulti}, dst, targets, []DeferredBatchTarget{
		{Idx: 0, MethodLabel: "sudo", Group: privpass.PromptGroupUser},
		{Idx: 1, MethodLabel: "sudo", Group: privpass.PromptGroupUser},
	}, "", nil, remotecanon.Sentinels{})
	if !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("期望 ErrInteractionCanceled，实际=%v", err)
	}
	if !slices.Equal(uiMulti.subjects, []string{"ops@198.51.100.81:22, ops@198.51.100.82:22"}) || !slices.Equal(
		uiMulti.prompts,
		[]string{"Enter sudo password for ops@198.51.100.81:22, ops@198.51.100.82:22"},
	) {
		t.Fatalf("多节点规范化弹窗应显示 user@host:port 列表: subjects=%q prompts=%q", uiMulti.subjects, uiMulti.prompts)
	}
}
