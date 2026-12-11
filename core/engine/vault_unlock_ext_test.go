package engine_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type vuRoutedVault struct {
	stores map[string]*sim.SimVault
}

//xops:syncclosure
//xops:borrowed
func (v *vuRoutedVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	s, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	return s.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (v *vuRoutedVault) PutAndVerify(ctx context.Context, ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	s, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrNotFound
	}
	return s.PutAndVerify(ctx, ref, box)
}

func (v *vuRoutedVault) Delete(ctx context.Context, ref secret.Ref) error {
	s, ok := v.stores[ref.Store()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	return s.Delete(ctx, ref)
}

type vuInteraction struct {
	interactive atomic.Bool
	denyConfirm atomic.Bool
	mu          sync.Mutex
	passByStore map[string]string
	defaultPass string
	subjects    []string
	promptCount atomic.Int32
	onEnter     func(subject string)
	gateCh      <-chan struct{}
}

func newVUInteraction(interactive bool, passByStore map[string]string) *vuInteraction {
	ui := &vuInteraction{passByStore: passByStore}
	ui.interactive.Store(interactive)
	return ui
}

func (u *vuInteraction) CanInteract() bool { return u.interactive.Load() }
func (u *vuInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	if !u.CanInteract() {
		return security.VerdictDeny, ports.ErrInteractionUnavailable
	}
	if u.denyConfirm.Load() {
		return security.VerdictDeny, nil
	}
	return security.VerdictAllow, nil
}
func (u *vuInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	if !u.CanInteract() {
		return "", ports.ErrInteractionUnavailable
	}
	return "ok", nil
}

//xops:syncclosure
//xops:borrowed
func (u *vuInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if !u.CanInteract() {
		return ports.ErrInteractionUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	u.promptCount.Add(1)
	u.mu.Lock()
	u.subjects = append(u.subjects, req.Subject())
	pw, ok := u.passByStore[req.Subject()]
	if !ok {
		pw = u.defaultPass
	}
	onEnter, gateCh := u.onEnter, u.gateCh
	u.mu.Unlock()
	if onEnter != nil {
		onEnter(req.Subject())
	}
	if gateCh != nil {
		select {
		case <-gateCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return secret.WithBytes([]byte(pw), func(box *secret.SecretBox) error { return fn(box) })
}

func (u *vuInteraction) resetCounts() {
	u.promptCount.Store(0)
	u.mu.Lock()
	u.subjects = nil
	u.mu.Unlock()
}

func (u *vuInteraction) snapshotSubjects() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.subjects)
}

type vuCheckingDialer struct {
	inner     ports.DialerPort
	stores    map[string]*sim.SimVault
	dialCount atomic.Int32
}

func (d *vuCheckingDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	d.dialCount.Add(1)
	for _, storeName := range inventory.CollectAuthSecretStores(hop.Auth()) {
		if v, ok := d.stores[storeName]; ok && v.IsLocked() {
			return nil, ports.ErrVaultLocked
		}
	}
	return d.inner.DialHop(ctx, hop, dig, parent)
}

type vuRig struct {
	clk          *sim.SimClock
	rng          *sim.SeededRand
	auditClust   *sim.SimAuditCluster
	auditSink    *sim.SimAuditSink
	scopedFS     *sim.SimScopedRootFS
	remoteFS     *sim.SimRemoteFS
	invStore     *sim.SimInventoryStore
	simMux       *sim.SimMuxSocket
	stores       map[string]*sim.SimVault
	vault        *vuRoutedVault
	ui           *vuInteraction
	dialer       *vuCheckingDialer
	transferRoot pathalg.LocalDir
	eng          *engine.Engine
}

func newVURig(t *testing.T, profile engine.PolicyProfile, interactive bool, storePasses map[string]string, graph inventory.Graph) *vuRig {
	t.Helper()
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261209)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	transferRoot, _ := pathalg.ParseLocalDir("/vu-sandbox/transfers")
	_ = scopedFS.EnsureRoot(transferRoot, 0o700)
	remoteFS := sim.NewSimRemoteFS(clk)
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	_ = remoteFS.MkdirAll(ctx, srvDir, 0o755)
	fPath, _ := pathalg.ParseRemotePath("/srv/data.txt")
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	_, _ = remoteFS.WriteFileAtomic(ctx, fPath, wSpec, strings.NewReader("payload"))

	stores := make(map[string]*sim.SimVault, len(storePasses))
	ctrls := make(map[string]ports.VaultControlPort, len(storePasses))
	known := make([]string, 0, len(storePasses))
	for name, pass := range storePasses {
		v := sim.NewUninitializedSimVault(rng.Fork())
		if err := secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error { return v.Init(ctx, box) }); err != nil {
			t.Fatalf("Init(%s): %v", name, err)
		}
		stores[name] = v
		ctrls[name] = v
		known = append(known, name)
	}
	slices.Sort(known)
	router, err := sim.NewSimVaultControlRouter(ctrls)
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	routed := &vuRoutedVault{stores: stores}
	invStore, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	innerSim := sim.NewSimDialer(clk, rng.Fork())
	ffDialer := &fullFacadeDialer{inner: innerSim, remoteFS: remoteFS}
	checkDialer := &vuCheckingDialer{inner: ffDialer, stores: stores}
	simMux := sim.NewSimMuxSocket(innerSim)
	esc := sim.NewSimPrivilegeEscalator()
	esc.SetRequiredPassword([]byte("sudo-secret"))
	privRFS := sim.NewSimPrivilegedRemoteFS(esc, remoteFS)
	ui := newVUInteraction(interactive, storePasses)
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
	defStore := ""
	if len(known) > 0 {
		defStore = known[0]
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    profile,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
			Approver:   approver,
		},
		Runtime: engine.RuntimeConfig{
			Clock:       clk,
			Entropy:     rng.Fork(),
			Interaction: ui,
			ScopedFS:    scopedFS,
			Env:         sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
			Terminal:    sim.NewSimTerminalPort(true, 100, 32),
		},
		Vault: engine.VaultConfig{
			Vault:         routed,
			ControlRouter: router,
			DefaultStore:  defStore,
			KnownStores:   known,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: esc,
			PrivilegedRemoteFS:  privRFS,
			ShellProbe:          sim.NewSimShellProbe(zeroProbe),
			Forwarder:           sim.NewSimForwarder(),
			MuxSocket:           simMux,
			Dialer:              checkDialer,
			RemoteFS: func(context.Context, ports.TransportConn) (ports.RemoteFSPort, error) {
				return nonClosingRemoteFS{RemoteFSPort: remoteFS}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return &vuRig{
		clk: clk, rng: rng, auditClust: auditClust, auditSink: auditSink,
		scopedFS: scopedFS, remoteFS: remoteFS, invStore: invStore, simMux: simMux,
		stores: stores, vault: routed, ui: ui, dialer: checkDialer, transferRoot: transferRoot, eng: eng,
	}
}

func (r *vuRig) close(t *testing.T) {
	t.Helper()
	if err := r.eng.Close(context.Background()); err != nil {
		t.Errorf("eng.Close: %v", err)
	}
	_ = r.auditSink.Close()
}

func (r *vuRig) seedSecret(t *testing.T, ref secret.Ref, val string) {
	t.Helper()
	if err := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
		return r.vault.PutAndVerify(context.Background(), ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(%s): %v", ref, err)
	}
}

func (r *vuRig) lockAll(t *testing.T) {
	t.Helper()
	for name, v := range r.stores {
		if err := v.Lock(context.Background()); err != nil {
			t.Fatalf("Lock(%s): %v", name, err)
		}
	}
}

func vuMustRef(t *testing.T, store, item string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef(store, item)
	if err != nil {
		t.Fatalf("secret.NewRef(%s/%s): %v", store, item, err)
	}
	return ref
}

func vuMustHost(t *testing.T, id, epRaw string) inventory.Host {
	t.Helper()
	hid, err := inventory.ParseHostID(id)
	if err != nil {
		t.Fatalf("ParseHostID: %v", err)
	}
	ep, err := netaddr.ParseEndpoint(epRaw)
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	return h
}

func vuMustIdentity(t *testing.T, id string, auth inventory.AuthMethod) inventory.Identity {
	t.Helper()
	iid, err := inventory.ParseIdentityID(id)
	if err != nil {
		t.Fatalf("ParseIdentityID: %v", err)
	}
	u, _ := option.ParseUsername("ops")
	it, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	return it
}

func vuMustNode(t *testing.T, spec inventory.NodeSpec) inventory.Node {
	t.Helper()
	if spec.Origin == nil {
		spec.Origin = inventory.NewOriginManaged()
	}
	n, err := inventory.NewNode(spec)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	return n
}

func TestEngine_CollectReferencedVaultStores_AllAuthVariantsAndProxyJump(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zeroResolved engine.ResolvedTarget
	if got := engine.CollectReferencedVaultStores(zeroResolved); got != nil {
		t.Fatalf("零值 ResolvedTarget 期望 nil，实际=%v", got)
	}

	hJump := vuMustHost(t, "h-jump", "10.80.0.1:22")
	hLeaf := vuMustHost(t, "h-leaf", "10.80.0.2:22")
	fp, _ := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	kb, _ := inventory.NewKeyPassphraseBinding(vuMustRef(t, "s-key", "kp-1"), fp)
	authKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), nil)
	authPW, _ := inventory.NewAuthPassword(vuMustRef(t, "s-pw", "pw-1"))
	rTOTP, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, vuMustRef(t, "s-totp", "seed-1"))
	rSec, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, vuMustRef(t, "s-rule", "pin-1"))
	rulesNE, _ := algebraic.NonEmptyFromSlice([]inventory.ChallengeRule{rTOTP, rSec})
	authKI, _ := inventory.NewAuthKeyboardInteractive(rulesNE)
	nestedComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](authKey, authKI))
	leafComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](authPW, nestedComp))

	idJump := vuMustIdentity(t, "id-jump", func() inventory.AuthMethod {
		a, _ := inventory.NewAuthPassword(vuMustRef(t, "s-bastion", "jump-pw"))
		return a
	}())
	idLeaf := vuMustIdentity(t, "id-leaf", leafComp)

	nidJump, _ := inventory.ParseNodeID("n-jump")
	nidLeaf, _ := inventory.ParseNodeID("n-leaf")
	jumpRoute, _ := option.ParseProxyJump("n-jump")
	nJump := vuMustNode(t, inventory.NodeSpec{ID: nidJump, HostRef: hJump.ID(), IdentityRef: algebraic.Some(idJump.ID())})
	nLeaf := vuMustNode(t, inventory.NodeSpec{
		ID: nidLeaf, HostRef: hLeaf.ID(), IdentityRef: algebraic.Some(idLeaf.ID()),
		Proxy:                jumpRoute,
		PrivilegePasswordRef: algebraic.Some(vuMustRef(t, "s-priv", "sudo-pw")),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{hJump, hLeaf},
		Identities:  []inventory.Identity{idJump, idLeaf},
		Nodes:       []inventory.Node{nJump, nLeaf},
		KnownStores: []string{"s-bastion", "s-key", "s-priv", "s-pw", "s-rule", "s-totp"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{
		"s-bastion": "p1", "s-key": "p2", "s-priv": "p3", "s-pw": "p4", "s-rule": "p5", "s-totp": "p6",
	}, g)
	defer rig.close(t)

	resolved, err := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "n-leaf"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	want := []string{"s-bastion", "s-key", "s-priv", "s-pw", "s-rule", "s-totp"}
	if got := engine.CollectReferencedVaultStores(resolved); !slices.Equal(got, want) {
		t.Fatalf("CollectReferencedVaultStores 失配: got=%v want=%v", got, want)
	}
}

func TestEngine_SingleTargetPreUnlock_SSHExecTransferMuxAndExplicitStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, privRef := buildSingleTargetPreUnlockRig(t)
	defer rig.close(t)

	assertSingleTargetExecAndProxyJumpUnlock(t, ctx, rig)
	assertSingleTargetPrivAndInteractiveUnlock(t, ctx, rig, privRef)
	assertSingleTargetTransferRelayAndSFTPUnlock(t, ctx, rig, privRef)
	assertMuxControlNeverPromptsUnlock(t, ctx, rig)
	assertEnsureVaultStoreUnlockedInteractiveAPI(t, ctx, rig)
}

func buildSingleTargetPreUnlockRig(t *testing.T) (*vuRig, secret.Ref) {
	t.Helper()
	hJump := vuMustHost(t, "h-jump", "10.81.0.1:22")
	hPW := vuMustHost(t, "h-pw", "10.81.0.2:22")
	hKey := vuMustHost(t, "h-key", "10.81.0.3:22")
	hTOTP := vuMustHost(t, "h-totp", "10.81.0.4:22")
	hDst := vuMustHost(t, "h-dst", "10.81.0.5:22")

	rJump := vuMustRef(t, "s-jump", "jump-pw")
	rPW := vuMustRef(t, "s-pw", "login-pw")
	rKey := vuMustRef(t, "s-key", "key-pass")
	rTOTP := vuMustRef(t, "s-totp", "totp-seed")
	rDst := vuMustRef(t, "s-dst", "dst-pw")
	rPriv := vuMustRef(t, "s-priv", "sudo-pw")

	fp, _ := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	kb, _ := inventory.NewKeyPassphraseBinding(rKey, fp)
	aJump, _ := inventory.NewAuthPassword(rJump)
	aPW, _ := inventory.NewAuthPassword(rPW)
	aKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), nil)
	rOTP, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, rTOTP)
	aTOTP, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rOTP))
	aDst, _ := inventory.NewAuthPassword(rDst)

	idJump := vuMustIdentity(t, "id-jump", aJump)
	idPW := vuMustIdentity(t, "id-pw", aPW)
	idKey := vuMustIdentity(t, "id-key", aKey)
	idTOTP := vuMustIdentity(t, "id-totp", aTOTP)
	idDst := vuMustIdentity(t, "id-dst", aDst)

	nidJump, _ := inventory.ParseNodeID("n-jump")
	nidPW, _ := inventory.ParseNodeID("n-pw")
	nidJumpLeaf, _ := inventory.ParseNodeID("n-jumped")
	nidKey, _ := inventory.ParseNodeID("n-key")
	nidTOTP, _ := inventory.ParseNodeID("n-totp")
	nidDst, _ := inventory.ParseNodeID("n-dst")

	jumpRoute, _ := option.ParseProxyJump("n-jump")
	nodes := []inventory.Node{
		vuMustNode(t, inventory.NodeSpec{ID: nidJump, HostRef: hJump.ID(), IdentityRef: algebraic.Some(idJump.ID())}),
		vuMustNode(t, inventory.NodeSpec{ID: nidPW, HostRef: hPW.ID(), IdentityRef: algebraic.Some(idPW.ID())}),
		vuMustNode(t, inventory.NodeSpec{ID: nidJumpLeaf, HostRef: hPW.ID(), IdentityRef: algebraic.Some(idPW.ID()), Proxy: jumpRoute}),
		vuMustNode(t, inventory.NodeSpec{ID: nidKey, HostRef: hKey.ID(), IdentityRef: algebraic.Some(idKey.ID())}),
		vuMustNode(t, inventory.NodeSpec{ID: nidTOTP, HostRef: hTOTP.ID(), IdentityRef: algebraic.Some(idTOTP.ID())}),
		vuMustNode(t, inventory.NodeSpec{ID: nidDst, HostRef: hDst.ID(), IdentityRef: algebraic.Some(idDst.ID())}),
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{hJump, hPW, hKey, hTOTP, hDst},
		Identities:  []inventory.Identity{idJump, idPW, idKey, idTOTP, idDst},
		Nodes:       nodes,
		KnownStores: []string{"s-dst", "s-jump", "s-key", "s-priv", "s-pw", "s-totp"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{
		"s-dst": "m-dst", "s-jump": "m-jump", "s-key": "m-key", "s-priv": "m-priv", "s-pw": "m-pw", "s-totp": "m-totp",
	}, g)
	rig.seedSecret(t, rJump, "jump-val")
	rig.seedSecret(t, rPW, "pw-val")
	rig.seedSecret(t, rKey, "key-val")
	rig.seedSecret(t, rTOTP, "JBSWY3DPEHPK3PXP")
	rig.seedSecret(t, rDst, "dst-val")
	rig.seedSecret(t, rPriv, "sudo-secret")
	return rig, rPriv
}

func assertSingleTargetExecAndProxyJumpUnlock(t *testing.T, ctx context.Context, rig *vuRig) {
	t.Helper()
	for _, tc := range []struct {
		target string
		stores []string
	}{
		{"n-pw", []string{"s-pw"}},
		{"n-key", []string{"s-key"}},
		{"n-totp", []string{"s-totp"}},
		{"n-jumped", []string{"s-jump", "s-pw"}},
	} {
		rig.lockAll(t)
		rig.ui.resetCounts()
		out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: tc.target, Command: "id"})
		if err != nil || out.Kind() != execution.OutcomeKindCompleted {
			t.Fatalf("Exec(%s) 应前置解锁并成功: out=%#v err=%v", tc.target, out, err)
		}
		if got := rig.ui.snapshotSubjects(); !slices.Equal(got, tc.stores) {
			t.Fatalf("Exec(%s) 解锁库失配: got=%v want=%v", tc.target, got, tc.stores)
		}
	}
}

func assertSingleTargetPrivAndInteractiveUnlock(t *testing.T, ctx context.Context, rig *vuRig, privRef secret.Ref) {
	t.Helper()
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	rig.lockAll(t)
	rig.ui.resetCounts()
	if out, err := rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw"}},
		Policy:      algebraic.Some(sudoPol),
		Command:     algebraic.Some(cmdPlan),
		PasswordRef: algebraic.Some(privRef),
	}); err != nil || out.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("ExecPrivileged 自动解锁失败: out=%#v err=%v", out, err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv", "s-pw"}) {
		t.Fatalf("ExecPrivileged 解锁库失配: got=%v", got)
	}

	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec: "n-pw", PrivilegePolicy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(privRef),
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("InteractiveSSH 自动解锁失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv", "s-pw"}) {
		t.Fatalf("InteractiveSSH 解锁库失配: got=%v", got)
	}

	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true, TargetSpec: "n-pw", PrivilegePolicy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(privRef),
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("RunExplicitSSHSession 自动解锁失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv", "s-pw"}) {
		t.Fatalf("RunExplicitSSHSession 解锁库失配: got=%v", got)
	}
}

func assertSingleTargetTransferRelayAndSFTPUnlock(t *testing.T, ctx context.Context, rig *vuRig, privRef secret.Ref) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	srcPath, _ := pathalg.ParseRemotePath("/srv/data.txt")
	dstPath, _ := pathalg.ParseRemotePath("/srv/relayed.txt")

	rig.lockAll(t)
	rig.ui.resetCounts()
	readRes, err := rig.eng.Transfer().ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw"}},
		Privilege:  engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(privRef)},
		Path:       srcPath,
	})
	if err != nil || string(readRes.Content) != "payload" {
		t.Fatalf("ReadRemoteFile 自动解锁失败: content=%q err=%v", string(readRes.Content), err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv", "s-pw"}) {
		t.Fatalf("ReadRemoteFile 解锁库失配: got=%v", got)
	}

	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Transfer().RelayRemoteTransfer(ctx, engine.RelayRemoteTransferRequest{
		SrcTarget:    engine.TargetInput{TargetSpec: "n-pw"},
		SrcPath:      srcPath,
		DstTarget:    engine.TargetInput{TargetSpec: "n-dst"},
		DstPath:      dstPath,
		DstPrivilege: engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(privRef)},
	}); err != nil {
		t.Fatalf("RelayRemoteTransfer 自动解锁失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-dst", "s-priv", "s-pw"}) {
		t.Fatalf("RelayRemoteTransfer 应一次性解锁 src+dst+priv: got=%v", got)
	}

	rig.lockAll(t)
	rig.ui.resetCounts()
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw"}},
		Privilege:   engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(privRef)},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession 自动解锁失败: %v", err)
	}
	_ = sess.Close(ctx)
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv", "s-pw"}) {
		t.Fatalf("OpenSFTPSession 解锁库失配: got=%v", got)
	}
}

func assertMuxControlNeverPromptsUnlock(t *testing.T, ctx context.Context, rig *vuRig) {
	t.Helper()
	sockPath, _ := pathalg.ParseLocalSourcePath("/tmp/xops-vu-mux.sock")
	rig.simMux.RegisterMaster(sockPath, 7777)
	rig.lockAll(t)
	rig.ui.resetCounts()

	muxReq := engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw"}},
		SocketPath: algebraic.Some(sockPath),
	}
	if _, err := rig.eng.Session().ProbeMux(ctx, muxReq); err != nil {
		t.Fatalf("ProbeMux: %v", err)
	}
	if _, err := rig.eng.Session().QueryMuxConnInfo(ctx, muxReq); err != nil && !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("QueryMuxConnInfo: %v", err)
	}
	if _, err := rig.eng.Session().QueryMuxChannels(ctx, muxReq); err != nil && !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("QueryMuxChannels: %v", err)
	}
	if _, err := rig.eng.Session().ControlMux(ctx, engine.MuxControlRequest{
		RemoteCall: muxReq.RemoteCall, SocketPath: muxReq.SocketPath, Action: ports.MuxActionCheck,
	}); err != nil {
		t.Fatalf("ControlMux(check): %v", err)
	}
	if rig.ui.promptCount.Load() != 0 || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("纯 Mux 控制操作严禁弹窗解锁 Vault: prompts=%d locked=%v", rig.ui.promptCount.Load(), rig.stores["s-pw"].IsLocked())
	}
	assertActiveReusableMuxSkipsHopAuthUnlock(t, ctx, rig)
}

func assertActiveReusableMuxSkipsHopAuthUnlock(t *testing.T, ctx context.Context, rig *vuRig) {
	t.Helper()
	cpSpec, err := option.ParseControlPath("/tmp/xops-vu-reuse-master.sock")
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	masterOpts := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterYes),
	)
	cm, err := rig.eng.Session().StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: masterOpts}},
	})
	if err != nil {
		t.Fatalf("StartControlMaster: %v", err)
	}
	h, hasHandle := cm.Handle().Get()
	defer func() {
		if hasHandle && h.IsValid() {
			_ = rig.eng.Session().StopControlMaster(context.Background(), h)
		}
		if done := cm.Done(); done != nil {
			<-done
		}
	}()

	reuseOpts := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec))
	assertActiveMuxExecAndPrivUnlock(t, ctx, rig, reuseOpts)

	if hasHandle && h.IsValid() {
		if err := rig.eng.Session().StopControlMaster(ctx, h); err != nil {
			t.Fatalf("StopControlMaster: %v", err)
		}
	}
	if done := cm.Done(); done != nil {
		<-done
	}
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "n-pw", CLIOptions: reuseOpts, Command: "id",
	}); err != nil {
		t.Fatalf("ControlMaster 停止后回退直连 Exec 失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("ControlMaster 停止后回退直连应自动解锁 s-pw: got=%v", got)
	}
}

func assertActiveMuxExecAndPrivUnlock(t *testing.T, ctx context.Context, rig *vuRig, reuseOpts option.OptionLayer) {
	t.Helper()
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "n-pw", CLIOptions: reuseOpts, Command: "id",
	}); err != nil {
		t.Fatalf("复用活跃 ControlMaster 的 Exec 失败: %v", err)
	}
	if rig.ui.promptCount.Load() != 0 || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("复用活跃 ControlMaster 时不应提示解锁跳点凭据库: prompts=%d locked=%v", rig.ui.promptCount.Load(), rig.stores["s-pw"].IsLocked())
	}

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: reuseOpts}},
		Policy:      algebraic.Some(sudoPol),
		PasswordRef: algebraic.Some(vuMustRef(t, "s-priv", "sudo-pw")),
		Command:     algebraic.Some(cmdPlan),
	}); err != nil {
		t.Fatalf("复用活跃 ControlMaster 的 ExecPrivileged 失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-priv"}) || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("复用活跃 ControlMaster 的提权应仅解锁 s-priv 不解锁 s-pw: got=%v s-pw.locked=%v", got, rig.stores["s-pw"].IsLocked())
	}
}

func assertEnsureVaultStoreUnlockedInteractiveAPI(t *testing.T, ctx context.Context, rig *vuRig) {
	t.Helper()
	rig.lockAll(t)
	rig.ui.resetCounts()
	if err := rig.eng.Vault().EnsureVaultStoreUnlockedInteractive(ctx, "s-pw"); err != nil {
		t.Fatalf("EnsureVaultStoreUnlockedInteractive(s-pw): %v", err)
	}
	if rig.stores["s-pw"].IsLocked() || rig.ui.promptCount.Load() != 1 {
		t.Fatalf("显式库解锁失配: locked=%v prompts=%d", rig.stores["s-pw"].IsLocked(), rig.ui.promptCount.Load())
	}
	rig.lockAll(t)
	rig.ui.resetCounts()
	if err := rig.eng.Vault().EnsureVaultStoreUnlockedInteractive(ctx, ""); err != nil {
		t.Fatalf("EnsureVaultStoreUnlockedInteractive(default): %v", err)
	}
	if rig.stores["s-dst"].IsLocked() || rig.ui.promptCount.Load() != 1 {
		t.Fatalf("默认库(s-dst)解锁失配: locked=%v prompts=%d", rig.stores["s-dst"].IsLocked(), rig.ui.promptCount.Load())
	}
}

func TestEngine_BatchPlaybookAndBatchSCP_PreUnlockOnceBeforeConcurrency(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h1 := vuMustHost(t, "hb-1", "10.82.0.1:22")
	h2 := vuMustHost(t, "hb-2", "10.82.0.2:22")
	h3 := vuMustHost(t, "hb-3", "10.82.0.3:22")
	hBatch := vuMustHost(t, "hb-4", "10.82.0.4:22")
	aOff1, _ := inventory.NewAuthPassword(vuMustRef(t, "offline", "p1"))
	aOff2, _ := inventory.NewAuthPassword(vuMustRef(t, "offline", "p2"))
	aSecB, _ := inventory.NewAuthPassword(vuMustRef(t, "sec-b", "p3"))
	aBatch, _ := inventory.NewAuthPassword(vuMustRef(t, "batch-only", "p4"))
	id1 := vuMustIdentity(t, "id-b1", aOff1)
	id2 := vuMustIdentity(t, "id-b2", aOff2)
	id3 := vuMustIdentity(t, "id-b3", aSecB)
	idBatch := vuMustIdentity(t, "id-b4", aBatch)

	n1ID, _ := inventory.ParseNodeID("nb-1")
	n2ID, _ := inventory.ParseNodeID("nb-2")
	n3ID, _ := inventory.ParseNodeID("nb-3")
	n4ID, _ := inventory.ParseNodeID("nb-batch")
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{h1, h2, h3, hBatch},
		Identities: []inventory.Identity{id1, id2, id3, idBatch},
		Nodes: []inventory.Node{
			vuMustNode(t, inventory.NodeSpec{ID: n1ID, HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID())}),
			vuMustNode(t, inventory.NodeSpec{ID: n2ID, HostRef: h2.ID(), IdentityRef: algebraic.Some(id2.ID())}),
			vuMustNode(t, inventory.NodeSpec{ID: n3ID, HostRef: h3.ID(), IdentityRef: algebraic.Some(id3.ID())}),
			vuMustNode(t, inventory.NodeSpec{ID: n4ID, HostRef: hBatch.ID(), IdentityRef: algebraic.Some(idBatch.ID()), Options: option.UnsetOptionLayer().WithBatchMode(true)}),
		},
		KnownStores: []string{"batch-only", "offline", "sec-b"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{
		"batch-only": "m-batch", "offline": "m-off", "sec-b": "m-b",
	}, g)
	defer rig.close(t)

	t1, _ := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "nb-1"})
	t2, _ := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "nb-2"})
	t3, _ := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "nb-3"})
	tBatch, _ := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "nb-batch"})

	assertBatchExecPreUnlockOnce(t, ctx, rig, t1, t2, t3, tBatch)
	assertPlaybookPreUnlockOnce(t, ctx, rig, t1, t2, t3, tBatch)
	assertBatchSCPPreUnlockOnce(t, ctx, rig, t1, t2, t3, tBatch)
}

func assertBatchExecPreUnlockOnce(t *testing.T, ctx context.Context, rig *vuRig, t1, t2, t3, tBatch engine.ResolvedTarget) {
	t.Helper()
	cmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "uname",
	})
	rig.lockAll(t)
	rig.ui.resetCounts()
	rep, err := rig.eng.Automation().BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{t1, t2, t3, tBatch}, Command: cmd, Concurrency: 4,
	})
	if err == nil || rep.SucceededCount() != 3 || rep.FailedCount() != 1 {
		t.Fatalf("BatchExec 期望 3 个交互目标成功 + 1 个 BatchMode 锁库目标失败: succ=%d fail=%d err=%v", rep.SucceededCount(), rep.FailedCount(), err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"offline", "sec-b"}) || !rig.stores["batch-only"].IsLocked() {
		t.Fatalf("BatchExec 期望每库只解锁 1 次且跳过 BatchMode 库: got=%v batchLocked=%v", got, rig.stores["batch-only"].IsLocked())
	}
}

func assertPlaybookPreUnlockOnce(t *testing.T, ctx context.Context, rig *vuRig, t1, t2, t3, tBatch engine.ResolvedTarget) {
	t.Helper()
	pb := mustBuildSingleShellPlaybook(t)
	rig.lockAll(t)
	rig.ui.resetCounts()
	res, err := rig.eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{t1, t2, t3, tBatch}, Concurrency: 4,
	})
	if err == nil || !res.IsValid() {
		t.Fatalf("RunPlaybook 期望部分失败（BatchMode 锁库目标）并产出有效报告: valid=%v err=%v", res.IsValid(), err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"offline", "sec-b"}) || !rig.stores["batch-only"].IsLocked() {
		t.Fatalf("RunPlaybook 期望每库只解锁 1 次且跳过 BatchMode 库: got=%v batchLocked=%v", got, rig.stores["batch-only"].IsLocked())
	}
}

func assertBatchSCPPreUnlockOnce(t *testing.T, ctx context.Context, rig *vuRig, t1, t2, t3, tBatch engine.ResolvedTarget) {
	t.Helper()
	if err := rig.scopedFS.WithRoot(rig.transferRoot, func(root ports.RootHandle) error {
		f, _ := pathalg.ParseLocalRootedDest("upload.txt")
		_, wErr := root.WriteChunk(f, 0, strings.NewReader("batch-scp"), 9, 0o600)
		return wErr
	}); err != nil {
		t.Fatalf("WriteChunk: %v", err)
	}
	srcRel, _ := pathalg.ParseLocalRootedDest("upload.txt")
	src, _ := engine.NewScopedUploadSource(rig.transferRoot, srcRel)
	dst, _ := pathalg.ParseRemotePath("/srv/upload.txt")

	rig.lockAll(t)
	rig.ui.resetCounts()
	rep, err := rig.eng.Transfer().BatchSCPUpload(ctx, engine.BatchSCPUploadRequest{
		Targets: []engine.BatchSCPTarget{
			{Target: t1}, {Target: t2}, {Target: t3}, {Target: tBatch},
		},
		Source: src, RemoteDest: dst, NodeConcurrency: 4,
	})
	if err == nil || rep.SucceededCount != 3 || rep.FailedCount != 1 {
		t.Fatalf("BatchSCPUpload 期望 3 成功 + 1 BatchMode 失败: succ=%d fail=%d err=%v", rep.SucceededCount, rep.FailedCount, err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"offline", "sec-b"}) || !rig.stores["batch-only"].IsLocked() {
		t.Fatalf("BatchSCPUpload 期望每库只解锁 1 次且跳过 BatchMode 库: got=%v batchLocked=%v", got, rig.stores["batch-only"].IsLocked())
	}
}

func TestEngine_ConcurrentPreUnlock_UnlockMuSerializesToSinglePrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h1 := vuMustHost(t, "hc-1", "10.83.0.1:22")
	h2 := vuMustHost(t, "hc-2", "10.83.0.2:22")
	a1, _ := inventory.NewAuthPassword(vuMustRef(t, "offline", "c1"))
	a2, _ := inventory.NewAuthPassword(vuMustRef(t, "offline", "c2"))
	id1 := vuMustIdentity(t, "id-c1", a1)
	id2 := vuMustIdentity(t, "id-c2", a2)
	n1ID, _ := inventory.ParseNodeID("nc-1")
	n2ID, _ := inventory.ParseNodeID("nc-2")
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{h1, h2},
		Identities: []inventory.Identity{id1, id2},
		Nodes: []inventory.Node{
			vuMustNode(t, inventory.NodeSpec{ID: n1ID, HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID())}),
			vuMustNode(t, inventory.NodeSpec{ID: n2ID, HostRef: h2.ID(), IdentityRef: algebraic.Some(id2.ID())}),
		},
		KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{"offline": "m-conc"}, g)
	defer rig.close(t)
	rig.lockAll(t)

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	rig.ui.mu.Lock()
	rig.ui.onEnter = func(string) { entered <- struct{}{} }
	rig.ui.gateCh = release
	rig.ui.mu.Unlock()

	errCh := make(chan error, 2)
	if err := conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		for _, target := range []string{"nc-1", "nc-2"} {
			tgt := target
			if gErr := n.Go(func(gCtx context.Context) error {
				_, execErr := rig.eng.Session().Exec(gCtx, engine.ExecRequest{TargetSpec: tgt, Command: "id"})
				errCh <- execErr
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		<-entered
		close(release)
		return nil
	}); err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	for range 2 {
		if e := <-errCh; e != nil {
			t.Fatalf("并发 Exec 期望全部成功，实际=%v", e)
		}
	}
	if rig.ui.promptCount.Load() != 1 {
		t.Fatalf("unlockMu 必须串行化并发解锁并仅弹窗 1 次，实际=%d", rig.ui.promptCount.Load())
	}
}

func TestEngine_VaultUnlock_StrictFailClosedExclusions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("batch_mode_non_interactive_keyfile_doctor_and_with_secret", func(t *testing.T) {
		assertCoreFailClosedExclusions(t, ctx)
	})
	t.Run("strict_agent_and_mcp_sandbox_never_prompt", func(t *testing.T) {
		assertStrictAgentAndMCPSandboxNeverPrompt(t, ctx)
	})
}

func buildExclusionTestGraph(t *testing.T) (inventory.Graph, secret.Ref, secret.Ref) {
	t.Helper()
	h1 := vuMustHost(t, "he-1", "10.84.0.1:22")
	rPW := vuMustRef(t, "offline", "ex-pw")
	rFree := vuMustRef(t, "offline", "ex-free")
	aPW, _ := inventory.NewAuthPassword(rPW)
	id1 := vuMustIdentity(t, "id-e1", aPW)
	n1ID, _ := inventory.ParseNodeID("ne-1")
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{h1},
		Identities:  []inventory.Identity{id1},
		Nodes:       []inventory.Node{vuMustNode(t, inventory.NodeSpec{ID: n1ID, HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID())})},
		KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, rPW, rFree
}

func assertCoreFailClosedExclusions(t *testing.T, ctx context.Context) {
	t.Helper()
	g, rPW, rFree := buildExclusionTestGraph(t)
	rig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{"offline": "m-ex"}, g)
	defer rig.close(t)
	rig.seedSecret(t, rPW, "pw")
	rig.seedSecret(t, rFree, "free")
	rig.lockAll(t)
	rig.ui.resetCounts()

	assertBatchDoctorAndWithSecretExclusions(t, ctx, rig, rPW)
	assertNonInteractAndStoreModeExclusions(t, ctx, rig, rFree)
}

func assertBatchDoctorAndWithSecretExclusions(t *testing.T, ctx context.Context, rig *vuRig, rPW secret.Ref) {
	t.Helper()
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "ne-1", CLIOptions: option.UnsetOptionLayer().WithBatchMode(true), Command: "id",
	}); !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("BatchMode=yes 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
	if _, err := rig.eng.Vault().VaultDoctor(ctx, engine.VaultDoctorRequest{}); err != nil || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("VaultDoctor 须零弹窗: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
	err := rig.eng.Vault().WithSecret(ctx, engine.WithSecretRequest{Ref: rPW}, func(*secret.SecretBox) error { return nil })
	if !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("WithSecret 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
}

func assertNonInteractAndStoreModeExclusions(t *testing.T, ctx context.Context, rig *vuRig, rFree secret.Ref) {
	t.Helper()
	rig.ui.interactive.Store(false)
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ne-1", Command: "id"}); !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("CanInteract=false Exec 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
	if err := rig.eng.Vault().DeleteSecret(ctx, engine.DeleteSecretRequest{Ref: rFree}); !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("CanInteract=false DeleteSecret 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
	if err := rig.eng.Vault().EnsureVaultStoreUnlockedInteractive(ctx, "offline"); err != nil || !rig.stores["offline"].IsLocked() || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("CanInteract=false EnsureVaultStoreUnlockedInteractive 须失败关闭零弹窗: err=%v locked=%v prompts=%d", err, rig.stores["offline"].IsLocked(), rig.ui.promptCount.Load())
	}
	rig.ui.interactive.Store(true)

	rig.stores["offline"].SetNonInteractive(true)
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ne-1", Command: "id"}); !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("non_interactive 库须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
	rig.stores["offline"].SetNonInteractive(false)

	rig.stores["offline"].SetUnlockMode(ports.VaultUnlockModeKeyFile)
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ne-1", Command: "id"}); !errors.Is(err, engine.ErrVaultLocked) || rig.ui.promptCount.Load() != 0 {
		t.Fatalf("key_file 库须零交互弹窗: err=%v prompts=%d", err, rig.ui.promptCount.Load())
	}
}

func assertStrictAgentAndMCPSandboxNeverPrompt(t *testing.T, ctx context.Context) {
	t.Helper()
	g, _, _ := buildExclusionTestGraph(t)

	strictRig := newVURig(t, engine.PolicyProfileStrictAgent, true, map[string]string{"offline": "m-sa"}, g)
	defer strictRig.close(t)
	strictRig.lockAll(t)
	if _, err := strictRig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ne-1", Command: "id"}); !errors.Is(err, engine.ErrVaultLocked) || strictRig.ui.promptCount.Load() != 0 {
		t.Fatalf("StrictAgent 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, strictRig.ui.promptCount.Load())
	}
	if err := strictRig.eng.Vault().EnsureVaultStoreUnlockedInteractive(ctx, "offline"); err != nil || !strictRig.stores["offline"].IsLocked() || strictRig.ui.promptCount.Load() != 0 {
		t.Fatalf("StrictAgent EnsureVaultStoreUnlockedInteractive 须零弹窗: err=%v locked=%v prompts=%d", err, strictRig.stores["offline"].IsLocked(), strictRig.ui.promptCount.Load())
	}

	mcpRig := newVURig(t, engine.PolicyProfileDirectOperator, true, map[string]string{"offline": "m-mcp"}, g)
	defer mcpRig.close(t)
	srv, err := mcpRig.eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(mcpRig.transferRoot), AllowOptionalReconciler: true,
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("MCPServer.Prepare: %v", err)
	}
	mcpRig.lockAll(t)
	mcpRig.ui.resetCounts()
	if _, err := mcpRig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ne-1", Command: "id"}); !errors.Is(err, engine.ErrVaultLocked) || mcpRig.ui.promptCount.Load() != 0 {
		t.Fatalf("挂载 MCP 沙箱后 Exec 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, mcpRig.ui.promptCount.Load())
	}
	res, body := callEngineMCPTool(t, srv, 901, protocol.ToolNameTerminalExec, map[string]any{
		"action": "batch_exec", "targets": []string{"ne-1"}, "command": "id",
	})
	if !res.IsError || mcpRig.ui.promptCount.Load() != 0 || !mcpRig.stores["offline"].IsLocked() {
		t.Fatalf("MCP batch_exec 须零弹窗且不解锁锁库: res=%+v body=%+v prompts=%d locked=%v", res, body, mcpRig.ui.promptCount.Load(), mcpRig.stores["offline"].IsLocked())
	}
	execRes, execBody := callEngineMCPTool(t, srv, 902, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ne-1", "command": "id",
	})
	if !execRes.IsError || mcpRig.ui.promptCount.Load() != 0 || !mcpRig.stores["offline"].IsLocked() {
		t.Fatalf("MCP exec 须零弹窗且不解锁锁库: res=%+v body=%+v prompts=%d locked=%v", execRes, execBody, mcpRig.ui.promptCount.Load(), mcpRig.stores["offline"].IsLocked())
	}
}

func TestEngine_RunPlaybook_LockedVaultSetsVaultLockedStepCode(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	g, _, _ := buildExclusionTestGraph(t)
	rig := newVURig(t, engine.PolicyProfileDirectOperator, false, map[string]string{"offline": "m-pb"}, g)
	defer rig.close(t)
	target, err := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ne-1"})
	if err != nil {
		t.Fatalf("ResolveTarget(ne-1): %v", err)
	}
	rig.lockAll(t)

	pb := mustBuildSingleShellPlaybook(t)
	res, err := rig.eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{target},
	})
	if err == nil || errors.Is(err, engine.ErrVaultLocked) || !res.IsValid() {
		t.Fatalf("锁定库非交互 RunPlaybook 期望非 ErrVaultLocked 的失败 + 有效报告: err=%v valid=%v", err, res.IsValid())
	}
	nodes := res.Report().Nodes()
	if len(nodes) != 1 || len(nodes[0].Steps()) != 1 {
		t.Fatalf("期望 1 节点 1 步骤，实际 nodes=%d", len(nodes))
	}
	sr := nodes[0].Steps()[0]
	out, ok := sr.Outcome().Get()
	ns, isNS := out.(*execution.OutcomeNotStarted)
	if !ok || !isNS || ns.Code() != "vault_locked" {
		t.Fatalf("锁定库失败步骤 OutcomeNotStarted.Code 期望 vault_locked，实际 ok=%v out=%#v", ok, out)
	}
}

func TestEngine_MuxPreUnlockEdgeCases_MultiHopFallbackRelayAndAutoAsk(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig, _ := buildSingleTargetPreUnlockRig(t)
	defer rig.close(t)
	rig.seedSecret(t, vuMustRef(t, "s-pw", "login-pw"), "sudo-secret")

	cpSpec, err := option.ParseControlPath("/tmp/xops-vu-edge-master.sock")
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	masterOpts := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterYes),
	)
	cm, err := rig.eng.Session().StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: masterOpts}},
	})
	if err != nil {
		t.Fatalf("StartControlMaster(n-pw): %v", err)
	}
	defer func() {
		if h, ok := cm.Handle().Get(); ok && h.IsValid() {
			_ = rig.eng.Session().StopControlMaster(context.Background(), h)
		}
		if done := cm.Done(); done != nil {
			<-done
		}
	}()
	reuseOpts := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec))

	assertMultiHopActiveLeafMuxUnlock(t, ctx, rig)
	assertActiveMuxLoginFallbackPrivilegeUnlock(t, ctx, rig, reuseOpts)
	assertRelayRemoteTransferActiveMuxSkipsSource(t, ctx, rig, reuseOpts)
	assertControlMasterAutoAskStillPreUnlocks(t, ctx, rig, cpSpec)
}

func assertMultiHopActiveLeafMuxUnlock(t *testing.T, ctx context.Context, rig *vuRig) {
	t.Helper()
	cpJumped, err := option.ParseControlPath("/tmp/xops-vu-edge-multihop.sock")
	if err != nil {
		t.Fatalf("ParseControlPath(multihop): %v", err)
	}
	masterOpts := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithPath(cpJumped).WithMaster(option.ControlMasterYes),
	)
	cm, err := rig.eng.Session().StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-jumped", CLIOptions: masterOpts}},
	})
	if err != nil {
		t.Fatalf("StartControlMaster(n-jumped): %v", err)
	}
	defer func() {
		if h, ok := cm.Handle().Get(); ok && h.IsValid() {
			_ = rig.eng.Session().StopControlMaster(context.Background(), h)
		}
		if done := cm.Done(); done != nil {
			<-done
		}
	}()
	reuseOpts := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithPath(cpJumped))

	// Multi-hop [n-jump (no mux, locked s-jump) -> n-pw (active leaf mux, locked s-pw)]:
	// 1. pool.WithLease op (ReadRemoteFile) MUST unlock s-jump (bastion) and skip s-pw (active leaf mux).
	remotePath, _ := pathalg.ParseRemotePath("/srv/data.txt")
	rig.lockAll(t)
	rig.ui.resetCounts()
	readRes, err := rig.eng.Transfer().ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-jumped", CLIOptions: reuseOpts}},
		Path:       remotePath,
	})
	if err != nil || string(readRes.Content) != "payload" {
		t.Fatalf("多跳活跃叶主控 ReadRemoteFile 应解锁跳板 s-jump 并成功: content=%q err=%v", string(readRes.Content), err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-jump"}) || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("多跳活跃叶主控 ReadRemoteFile 期望仅解锁 s-jump: got=%v s-pw.locked=%v", got, rig.stores["s-pw"].IsLocked())
	}

	// 2. Session op (Exec) bypasses entire ProxyJump chain via PrepareSessionMuxOrPlan -> 0 prompts.
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "n-jumped", CLIOptions: reuseOpts, Command: "id",
	}); err != nil {
		t.Fatalf("多跳活跃叶主控 Session Exec 应直连叶主控并成功: %v", err)
	}
	if rig.ui.promptCount.Load() != 0 || !rig.stores["s-jump"].IsLocked() || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("多跳活跃叶主控 Session Exec 应零弹窗: prompts=%d jumpLocked=%v pwLocked=%v",
			rig.ui.promptCount.Load(), rig.stores["s-jump"].IsLocked(), rig.stores["s-pw"].IsLocked())
	}
}

func assertActiveMuxLoginFallbackPrivilegeUnlock(t *testing.T, ctx context.Context, rig *vuRig, reuseOpts option.OptionLayer) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	sudoNonInter, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})

	// 1. ExecPrivileged with sudo + no PasswordRef + PrivilegePromptDeny over active mux MUST unlock s-pw for login fallback.
	rig.lockAll(t)
	rig.ui.resetCounts()
	if out, err := rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: reuseOpts}},
		Policy:     algebraic.Some(sudoPol),
		PromptMode: ports.PrivilegePromptDeny,
		Command:    algebraic.Some(cmdPlan),
	}); err != nil || out.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("活跃主控 sudo AllowLoginFallback ExecPrivileged 失败: out=%#v err=%v", out, err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("活跃主控 sudo AllowLoginFallback 期望解锁 s-pw，实际=%v", got)
	}

	// 2. RunExplicitSSHSession with sudo + no PasswordRef + PrivilegePromptDeny over active mux MUST unlock s-pw.
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true, TargetSpec: "n-pw", CLIOptions: reuseOpts,
		PrivilegePolicy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptDeny,
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("活跃主控 sudo AllowLoginFallback RunExplicitSSHSession 失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("活跃主控 RunExplicitSSHSession sudo 登录回退期望解锁 s-pw，实际=%v", got)
	}

	// 3. Privileged ReadRemoteFile (transfer) with sudo + AllowLoginFallback over active mux MUST unlock s-pw.
	remotePath, _ := pathalg.ParseRemotePath("/srv/data.txt")
	rig.lockAll(t)
	rig.ui.resetCounts()
	if rd, err := rig.eng.Transfer().ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: reuseOpts}},
		Path:       remotePath,
		Privilege:  engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: engine.PrivilegePromptDeny},
	}); err != nil || string(rd.Content) != "payload" {
		t.Fatalf("活跃主控 sudo AllowLoginFallback ReadRemoteFile 失败: content=%q err=%v", string(rd.Content), err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("活跃主控 ReadRemoteFile sudo 登录回退期望解锁 s-pw，实际=%v", got)
	}

	// 4. NonInteractive sudo over active mux does NOT touch vault -> 0 prompts.
	rig.lockAll(t)
	rig.ui.resetCounts()
	_, _ = rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: reuseOpts}},
		Policy:     algebraic.Some(sudoNonInter),
		Command:    algebraic.Some(cmdPlan),
	})
	if rig.ui.promptCount.Load() != 0 || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("活跃主控 NonInteractive sudo 不应解锁 Vault: prompts=%d locked=%v", rig.ui.promptCount.Load(), rig.stores["s-pw"].IsLocked())
	}
}

func assertRelayRemoteTransferActiveMuxSkipsSource(t *testing.T, ctx context.Context, rig *vuRig, reuseOpts option.OptionLayer) {
	t.Helper()
	srcPath, _ := pathalg.ParseRemotePath("/srv/data.txt")
	dstPath, _ := pathalg.ParseRemotePath("/srv/relay_mux.txt")
	rig.lockAll(t)
	rig.ui.resetCounts()
	if _, err := rig.eng.Transfer().RelayRemoteTransfer(ctx, engine.RelayRemoteTransferRequest{
		SrcTarget: engine.TargetInput{TargetSpec: "n-pw", CLIOptions: reuseOpts},
		SrcPath:   srcPath,
		DstTarget: engine.TargetInput{TargetSpec: "n-dst"},
		DstPath:   dstPath,
	}); err != nil {
		t.Fatalf("RelayRemoteTransfer 活跃源主控失败: %v", err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-dst"}) || !rig.stores["s-pw"].IsLocked() {
		t.Fatalf("RelayRemoteTransfer 源端命中活跃主控时应仅解锁 s-dst: got=%v s-pw.locked=%v", got, rig.stores["s-pw"].IsLocked())
	}
}

func assertControlMasterAutoAskStillPreUnlocks(t *testing.T, ctx context.Context, rig *vuRig, cpSpec option.ControlPathSpec) {
	t.Helper()
	autoAskOpts := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterAutoAsk),
	)
	// 1. Declining autoask fails closed with ErrMuxUnavailable, yet pre-unlock was NOT skipped by active mux probe.
	rig.lockAll(t)
	rig.ui.resetCounts()
	rig.ui.denyConfirm.Store(true)
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "n-pw", CLIOptions: autoAskOpts, Command: "id",
	}); !errors.Is(err, engine.ErrMuxUnavailable) {
		rig.ui.denyConfirm.Store(false)
		t.Fatalf("ControlMaster=autoask 拒绝复用期望 ErrMuxUnavailable，实际=%v", err)
	}
	rig.ui.denyConfirm.Store(false)
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("ControlMaster=autoask 不应跳过前置解锁，期望解锁 s-pw，实际=%v", got)
	}

	// 2. Approving autoask also does not treat autoask as auto-reusable, pre-unlocks s-pw, and completes.
	rig.lockAll(t)
	rig.ui.resetCounts()
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "n-pw", CLIOptions: autoAskOpts, Command: "id",
	})
	if err != nil || out.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("ControlMaster=autoask 批准复用期望成功: out=%#v err=%v", out, err)
	}
	if got := rig.ui.snapshotSubjects(); !slices.Equal(got, []string{"s-pw"}) {
		t.Fatalf("ControlMaster=autoask 批准复用前同样应已完成前置解锁，实际=%v", got)
	}
}
