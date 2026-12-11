package engine_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func writeUnencryptedEd25519KeyInRoot(
	t *testing.T,
	rootFS ports.ScopedRootFS,
	dir pathalg.LocalDir,
	name string,
) (ssh.PublicKey, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := rootFS.EnsureRoot(dir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	dest, _ := pathalg.ParseLocalRootedDest(name)
	if err := rootFS.WithRoot(dir, func(r ports.RootHandle) error {
		return r.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(pemBytes)
			return wErr
		})
	}); err != nil {
		t.Fatalf("AtomicReplace(%s): %v", name, err)
	}
	fullPath, _ := dir.JoinComponent(name)
	return signer.PublicKey(), fullPath.String(), ssh.FingerprintSHA256(signer.PublicKey())
}

type bastionRelaySSHStub struct {
	hostSigner     ssh.Signer
	authorizedPubs []ssh.PublicKey
	target         *rememberSSHStub
}

func (b *bastionRelaySSHStub) dialOnDemand(ctx context.Context) (net.Conn, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	srvNursery, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	done := make(chan struct{})
	if gErr := srvNursery.Go(func(context.Context) error {
		defer close(done)
		defer func() { _ = ln.Close() }()
		sConn, aErr := ln.Accept()
		_ = ln.Close()
		if aErr != nil {
			return nil
		}
		b.serveConn(sConn)
		return nil
	}); gErr != nil {
		_ = ln.Close()
		_ = srvNursery.Close()
		return nil, gErr
	}
	var nd net.Dialer
	cliConn, err := nd.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		<-done
		_ = srvNursery.Close()
		return nil, err
	}
	return &syncCloseNetConn{Conn: cliConn, done: done, nursery: srvNursery}, nil
}

func (b *bastionRelaySSHStub) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, allowed := range b.authorizedPubs {
				if string(key.Marshal()) == string(allowed.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("unauthorized bastion key")
		},
	}
	cfg.AddHostKey(b.hostSigner)
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
			ssh.DiscardRequests(reqs)
			return nil
		})
		for newCh := range chans {
			ch := newCh
			if ch.ChannelType() != "direct-tcpip" {
				_ = ch.Reject(ssh.UnknownChannelType, "only direct-tcpip")
				continue
			}
			_ = n.Go(func(context.Context) error {
				b.relayDirectTCPIP(ch)
				return nil
			})
		}
		return nil
	})
}

func (b *bastionRelaySSHStub) relayDirectTCPIP(newCh ssh.NewChannel) {
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()
	dstConn, err := b.target.dialOnDemand(context.Background())
	if err != nil {
		return
	}
	defer func() { _ = dstConn.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error { ssh.DiscardRequests(reqs); return nil })
		_ = n.Go(func(context.Context) error { _, _ = io.Copy(dstConn, ch); _ = dstConn.Close(); return nil })
		_, _ = io.Copy(ch, dstConn)
		_ = ch.Close()
		return nil
	})
}

func TestEngine_AutoRemember_PreResolvedCLIOptionsAndProxyJumpCanonicalized(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	targetSrv := newRememberSSHStub(t, "", "sudo-unused")
	bastionHostSigner, _ := generateEd25519TestSigner(t)
	bastionSrv := &bastionRelaySSHStub{hostSigner: bastionHostSigner, target: targetSrv}

	base := newLoopbackRigBase(t, false)
	vault := sim.NewSimVault(base.rng.Fork())
	invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
	ui := newScriptedInteractionPort(true)
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)

	bastionPub, bastionKeyPath, _ := writeUnencryptedEd25519KeyInRoot(t, base.rootFS, base.homeDir, "id_bastion_h4")
	targetPub, targetKeyPath, _ := writeUnencryptedEd25519KeyInRoot(t, base.rootFS, base.homeDir, "id_target_h4")
	bastionSrv.authorizedPubs = []ssh.PublicKey{bastionPub}
	targetSrv.authorizedPubs = []ssh.PublicKey{targetPub}

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  base.auditSink,
			Reconciler: base.cluster,
			Approver:   approver,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          base.clk,
			Entropy:        base.rng.Fork(),
			ScopedFS:       base.rootFS,
			OperatorReadFS: base.readFS,
			Env:            base.env,
			Interaction:    ui,
		},
		Vault: engine.VaultConfig{
			Vault:        vault,
			Control:      vault,
			DefaultStore: "vault",
			KnownStores:  []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			RememberPrompted: engine.RememberNever,
		},
		Network: engine.NetworkConfig{
			DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
				if addr == "127.0.0.1:22961" {
					return bastionSrv.dialOnDemand(dCtx)
				}
				return targetSrv.dialOnDemand(dCtx)
			},
		},
	})
	if err != nil {
		t.Fatalf("engine.New(H4): %v", err)
	}
	defer closeEngineChecked(t, eng)

	bEP, _ := netaddr.ParseEndpoint("127.0.0.1:22961")
	bHID, _ := inventory.ParseHostID("host-corp-bastion")
	bHost, _ := inventory.NewHost(inventory.HostSpec{ID: bHID, Endpoint: bEP})
	_, _ = eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: bHost})
	bIID, _ := inventory.ParseIdentityID("id-corp-bastion")
	bUser, _ := option.ParseUsername("jump")
	bKP, _ := inventory.ParseKeyPathSpec(bastionKeyPath)
	bAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(bKP), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	bIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: bIID, User: bUser, Auth: bAuth})
	_, _ = eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: bIdent})
	bNID, _ := inventory.ParseNodeID("corp-bastion")
	bAlias, _ := inventory.ParseAlias("jump-al")
	bNode, _ := inventory.NewNode(inventory.NodeSpec{
		ID: bNID, HostRef: bHID, IdentityRef: algebraic.Some(bIID),
		Aliases: []inventory.Alias{bAlias}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: bNode}); err != nil {
		t.Fatalf("CreateNode(corp-bastion): %v", err)
	}

	jumpRoute, err := option.ParseProxyJump("jump-al")
	if err != nil {
		t.Fatalf("ParseProxyJump: %v", err)
	}
	cliOpts := keyCLIOpts(t, targetKeyPath).
		WithProxyRoute(jumpRoute).
		WithServerAliveInterval(algebraic.FromStdDuration(15 * time.Second))
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "deploy@127.0.0.1:22962", CLIOptions: cliOpts, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(H4): %v", err)
	}

	out, err := eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI:   true,
		Target:        resolved,
		Command:       "id",
		RememberMode:  algebraic.Some(engine.RememberAlways),
		RememberAlias: "via-jump",
	})
	assertExecOK(t, out, err, "H4 RunExplicitSSHSession")

	savedNode, _, err := eng.Inventory().LookupNode(ctx, "via-jump", engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(via-jump): %v", err)
	}
	if sai, ok := savedNode.Options().ServerAliveInterval().Get(); !ok || sai.Std() != 15*time.Second {
		t.Fatalf("H4 回归：预解析路径丢弃了非目标 CLI 选项 ServerAliveInterval，实际=%v", savedNode.Options().ServerAliveInterval())
	}
	jc, ok := savedNode.Proxy().(*option.ProxyJumpChain)
	hop0, hasHop0 := jc.Hops().Head()
	if !ok || !jc.IsValid() || !hasHop0 || hop0.Host() != "corp-bastion" {
		t.Fatalf("H4 回归：ProxyJump 未保留或未规范改写为 corp-bastion，实际=%#v", savedNode.Proxy())
	}
	savedIdent, _, _ := eng.Inventory().GetIdentity(ctx, mustNodeIdentityID(t, savedNode), engine.InventoryQueryRequest{})
	pkSaved, ok := savedIdent.Auth().(*inventory.AuthPrivateKey)
	pkSavedHead, _ := pkSaved.KeyPaths().Head()
	if !ok || pkSavedHead.String() != targetKeyPath {
		t.Fatalf("H6+H4 回归：无密私钥未持久化为 AuthPrivateKey(%s)，实际=%#v", targetKeyPath, savedIdent.Auth())
	}
}

func TestEngine_AutoRemember_UnencryptedKeyAdHocPersistsAsPrivateKeyAndReconnects(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	pub, keyPath, _ := writeUnencryptedEd25519KeyInRoot(t, rig.base.rootFS, rig.base.homeDir, "id_nopass_h6")
	srv.authorizedPubs = []ssh.PublicKey{pub}

	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22965", CLIOptions: keyCLIOpts(t, keyPath),
		Command: "hostname", RememberAlias: "nopass-h6",
	})
	assertExecOK(t, out, err, "H6 adhoc nopass key")

	node, _, err := rig.eng.Inventory().LookupNode(ctx, "nopass-h6", engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(nopass-h6): %v", err)
	}
	ident, _, _ := rig.eng.Inventory().GetIdentity(ctx, mustNodeIdentityID(t, node), engine.InventoryQueryRequest{})
	pkAuth, ok := ident.Auth().(*inventory.AuthPrivateKey)
	pkHead, _ := pkAuth.KeyPaths().Head()
	if !ok || pkHead.String() != keyPath {
		t.Fatalf("H6 回归：无密私钥应落盘为 AuthPrivateKey(%s)，实际=%#v", keyPath, ident.Auth())
	}

	out2, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "nopass-h6", CLIOptions: acceptNewCLIOpts(), Command: "uptime",
	})
	assertExecOK(t, out2, err, "H6 saved node reconnect")
}

func TestEngine_AutoRemember_PoolCacheHitWithExplicitRemember(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberNever})
	defer rig.close(t)

	pub, keyPath, _ := writeUnencryptedEd25519KeyInRoot(t, rig.base.rootFS, rig.base.homeDir, "id_m3_pool")
	srv.authorizedPubs = []ssh.PublicKey{pub}
	opts := keyCLIOpts(t, keyPath)

	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22970", CLIOptions: opts, Command: "id",
	})
	assertExecOK(t, out, err, "M3 warmup")
	if rig.srv.dialCount.Load() != 1 {
		t.Fatalf("期望预热拨号 1 次，实际=%d", rig.srv.dialCount.Load())
	}

	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22970", CLIOptions: opts, Command: "id",
		RememberMode: algebraic.Some(engine.RememberAlways), RememberAlias: "pool-cached",
	})
	assertExecOK(t, out, err, "M3 pool hit remember")
	if rig.srv.dialCount.Load() != 1 {
		t.Fatalf("期望命中连接池（dialCount=1），实际=%d", rig.srv.dialCount.Load())
	}
	if _, _, lErr := rig.eng.Inventory().LookupNode(ctx, "pool-cached", engine.InventoryQueryRequest{}); lErr != nil {
		t.Fatalf("M3 回归：连接池命中叠加显式 --remember 应保存节点 pool-cached: %v", lErr)
	}

	rig.resetNotices()
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22970", CLIOptions: opts, Command: "id",
		RememberMode: algebraic.Some(engine.RememberAlways), RememberAlias: "pool-cached",
	})
	assertExecOK(t, out, err, "M3 repeated plan")
	if len(rig.noticeKeys()) != 0 {
		t.Fatalf("M3 回归：同计划刚落盘后重复复用不应再次告警或重复落盘，实际 notices=%v", rig.noticeKeys())
	}

	noCheckOpts := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo).
		WithIdentityFiles(mustIdentityPathList(t, keyPath)).WithIdentitiesOnly(true)
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22971", CLIOptions: noCheckOpts, Command: "id",
	})
	assertExecOK(t, out, err, "M3+H1 warmup")
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22971", CLIOptions: noCheckOpts, Command: "id",
		RememberMode: algebraic.Some(engine.RememberAlways), RememberAlias: "never-pool-nocheck",
	})
	assertExecOK(t, out, err, "M3+H1 pool hit")
	if _, _, lErr := rig.eng.Inventory().LookupNode(ctx, "never-pool-nocheck", engine.InventoryQueryRequest{}); lErr == nil {
		t.Fatal("M3+H1 回归：StrictHostKeyChecking=no 即使命中连接池也绝不能保存")
	}
}

type multiStoreStatusVaultControl struct {
	ports.VaultControlPort
	stores []string
}

func (m multiStoreStatusVaultControl) Status(ctx context.Context) (ports.VaultStatus, error) {
	st, err := m.VaultControlPort.Status(ctx)
	if err != nil {
		return st, err
	}
	return ports.NewVaultStatus(ports.VaultStatusSpec{
		State:       st.State(),
		UnlockMode:  algebraic.Some(st.EffectiveUnlockMode()),
		KnownStores: slices.Clone(m.stores),
	})
}

func TestEngine_AutoRemember_ApproverForwardedAndMultiStoreFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "m4-ssh-pw", "sudo-unused")
	base := newLoopbackRigBase(t, false)
	vault := sim.NewUninitializedSimVault(base.rng.Fork())
	_ = secret.WithBytes([]byte("master-m4"), func(box *secret.SecretBox) error { return vault.Init(ctx, box) })
	_ = vault.Lock(ctx)
	invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
	ui := newScriptedInteractionPort(true)
	guard := engine.DefaultGuardrailConfig()
	guard.ApprovalThreshold = security.RiskModerate
	var notices []domi18n.MessageID
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictOperator,
			Guardrail:  guard,
			AuditSink:  base.auditSink,
			Reconciler: base.cluster,
			Approver:   nil,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          base.clk,
			Entropy:        base.rng.Fork(),
			ScopedFS:       base.rootFS,
			OperatorReadFS: base.readFS,
			Env:            base.env,
			Interaction:    ui,
		},
		Vault: engine.VaultConfig{
			Vault:        vault,
			Control:      multiStoreStatusVaultControl{VaultControlPort: vault, stores: []string{"vault"}},
			DefaultStore: "vault",
			KnownStores:  []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			RememberPrompted: engine.RememberAlways,
			OnRememberNotice: func(msg domi18n.Message) { notices = append(notices, msg.ID()) },
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(M4-approver): %v", err)
	}
	defer closeEngineChecked(t, eng)

	denyApprover := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	denyApprover.SetOnPrompt(func(context.Context, ports.ApprovalPromptRequest) {
		if denyApprover.PromptCount() == 1 {
			denyApprover.SetDecision(ports.ApprovalDecisionApproved)
		} else {
			denyApprover.SetDecision(ports.ApprovalDecisionDenied)
		}
	})
	ui.pushSecret("m4-ssh-pw")
	out, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22975", CLIOptions: acceptNewCLIOpts(), Command: "id",
		Risk: algebraic.Some(security.RiskSafe), Approver: denyApprover, RememberAlias: "m4-denied",
	})
	assertExecOK(t, out, err, "M4 deny unlock exec")
	if denyApprover.PromptCount() < 2 {
		t.Fatalf("M4 回归：锁定库自动解锁必须透传请求级 Approver 并触发第 2 笔审批，实际=%d", denyApprover.PromptCount())
	}
	if _, _, lErr := eng.Inventory().LookupNode(ctx, "m4-denied", engine.InventoryQueryRequest{}); lErr == nil {
		t.Fatal("M4 回归：请求级 Approver 拒批后不得解锁或落盘 m4-denied")
	}
	if st, sErr := vault.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("M4 回归：拒批后凭据库必须保持锁定态，实际=%v err=%v", st.State(), sErr)
	}

	allowApprover := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	allowApprover.SetDecision(ports.ApprovalDecisionApproved)
	ui.pushSecret("m4-ssh-pw", "master-m4")
	out, err = eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22976", CLIOptions: acceptNewCLIOpts(), Command: "id",
		Risk: algebraic.Some(security.RiskSafe), Approver: allowApprover, RememberAlias: "m4-unlocked",
	})
	assertExecOK(t, out, err, "M4 unlock with request approver")
	if allowApprover.PromptCount() < 3 {
		t.Fatalf("M4 回归：Exec、锁定库解锁与 VaultSaga 落盘均须经请求级 Approver 审批，实际审批次数=%d", allowApprover.PromptCount())
	}
	if _, _, lErr := eng.Inventory().LookupNode(ctx, "m4-unlocked", engine.InventoryQueryRequest{}); lErr != nil {
		t.Fatalf("M4 解锁后期望落盘 m4-unlocked: %v", lErr)
	}

	base2 := newLoopbackRigBase(t, false)
	vault2 := sim.NewSimVault(base2.rng.Fork())
	invStore2, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
	ui2 := newScriptedInteractionPort(true)
	approver2 := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver2.SetDecision(ports.ApprovalDecisionApproved)
	var notices2 []domi18n.MessageID
	eng2, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  base2.auditSink,
			Reconciler: base2.cluster,
			Approver:   approver2,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          base2.clk,
			Entropy:        base2.rng.Fork(),
			ScopedFS:       base2.rootFS,
			OperatorReadFS: base2.readFS,
			Env:            base2.env,
			Interaction:    ui2,
		},
		Vault: engine.VaultConfig{
			Vault:   vault2,
			Control: multiStoreStatusVaultControl{VaultControlPort: vault2, stores: []string{"vault-a", "vault-b"}},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore2,
			RememberPrompted: engine.RememberAlways,
			OnRememberNotice: func(msg domi18n.Message) { notices2 = append(notices2, msg.ID()) },
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(M4-multistore): %v", err)
	}
	defer closeEngineChecked(t, eng2)

	ui2.pushSecret("m4-ssh-pw")
	out2, err := eng2.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22977", CLIOptions: acceptNewCLIOpts(), Command: "id",
		RememberAlias: "m4-ambiguous",
	})
	assertExecOK(t, out2, err, "M4 multi-store ambiguous")
	if _, _, lErr := eng2.Inventory().LookupNode(ctx, "m4-ambiguous", engine.InventoryQueryRequest{}); lErr == nil {
		t.Fatal("M4 回归：多凭据存储未指定 DefaultVaultStore 时必须失败关闭，不得静默挑选首项")
	}
	if !slices.Contains(notices2, domi18n.KeyUCEngineRememberWarnFailed) {
		t.Fatalf("M4 多库歧义期望 KeyUCEngineRememberWarnFailed，实际=%v", notices2)
	}
}

func TestEngine_AutoRemember_AdHocHostReuseAndCollisionFreeIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "m5-ssh-pw", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	uOps, _ := option.ParseUsername("ops")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	epReuse, _ := netaddr.ParseEndpoint("127.0.0.1:22980")
	hidReuse, _ := inventory.ParseHostID("host-reuse")
	hReuse, _ := inventory.NewHost(inventory.HostSpec{ID: hidReuse, Endpoint: epReuse})
	_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hReuse})
	iidReuse, _ := inventory.ParseIdentityID("id-reuse")
	idReuse, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iidReuse, User: uOps, Auth: ag})
	_, _ = rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: idReuse})

	rig.ui.pushSecret("m5-ssh-pw")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22980", CLIOptions: acceptNewCLIOpts(), Command: "id",
		RememberAlias: "reuse",
	})
	assertExecOK(t, out, err, "M5 host reuse")
	nReuse, _, err := rig.eng.Inventory().LookupNode(ctx, "reuse", engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("M5 回归：host-reuse/id-reuse 冲突导致落盘失败: %v", err)
	}
	if nReuse.HostRef().String() != "host-reuse" {
		t.Fatalf("M5 回归：同端点既有 host-reuse 应被复用，实际=%s", nReuse.HostRef())
	}
	if mustNodeIdentityID(t, nReuse).String() != "id-reuse-2" {
		t.Fatalf("M5 回归：id-reuse 已占用时应分配 id-reuse-2，实际=%v", nReuse.IdentityRef())
	}

	epOther, _ := netaddr.ParseEndpoint("127.0.0.1:22999")
	hidClash, _ := inventory.ParseHostID("host-clash")
	hClash, _ := inventory.NewHost(inventory.HostSpec{ID: hidClash, Endpoint: epOther})
	_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hClash})
	iidClash, _ := inventory.ParseIdentityID("id-clash")
	idClash, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iidClash, User: uOps, Auth: ag})
	_, _ = rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: idClash})

	rig.ui.pushSecret("m5-ssh-pw")
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22981", CLIOptions: acceptNewCLIOpts(), Command: "id",
		RememberAlias: "clash",
	})
	assertExecOK(t, out, err, "M5 host/id collision")
	nClash, _, err := rig.eng.Inventory().LookupNode(ctx, "clash", engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("M5 回归：host-clash/id-clash 冲突导致落盘失败: %v", err)
	}
	if nClash.HostRef().String() != "host-clash-2" || mustNodeIdentityID(t, nClash).String() != "id-clash-2" {
		t.Fatalf("M5 回归：不同端点 host-clash/id-clash 应分配 -2 后缀，实际 host=%s ident=%v", nClash.HostRef(), nClash.IdentityRef())
	}
}

func TestEngine_AutoRemember_MultiKeyIdentitySplitReloginsCleanly(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	pubB, keyPathB, fpBStr := writeEncryptedTestKeyInRoot(t, rig.base.rootFS, rig.base.homeDir, "id_multikey_b", "pass-key-b")
	srv.authorizedPubs = []ssh.PublicKey{pubB}
	missingKeyA, err := rig.base.homeDir.JoinComponent("id_multikey_missing_a")
	if err != nil {
		t.Fatalf("JoinComponent: %v", err)
	}
	kpA, _ := inventory.ParseKeyPathSpec(missingKeyA.String())
	kpB, _ := inventory.ParseKeyPathSpec(keyPathB)
	multiAuth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA, kpB), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}

	ep, _ := netaddr.ParseEndpoint("127.0.0.1:22981")
	hid, _ := inventory.ParseHostID("host-mk-h3")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: host})
	iid, _ := inventory.ParseIdentityID("id-mk-h3")
	user, _ := option.ParseUsername("deploy")
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: multiAuth})
	_, _ = rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident})
	nid, _ := inventory.ParseNodeID("mk-h3")
	node, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged()})
	if _, err := rig.eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: node}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	rig.ui.pushSecret("pass-key-b")
	out1, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "mk-h3", CLIOptions: acceptNewCLIOpts(), Command: "id"})
	assertExecOK(t, out1, err, "H3 first login with keyB")

	savedIdent, _, err := rig.eng.Inventory().GetIdentity(ctx, iid, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	comp, ok := savedIdent.Auth().(*inventory.AuthComposite)
	if !ok || len(comp.Methods()) != 2 {
		t.Fatalf("H3 回归：多键记住口令后应拆分为 2 项 AuthComposite，实际=%#v", savedIdent.Auth())
	}
	boundPK, ok := comp.Methods()[0].(*inventory.AuthPrivateKey)
	if !ok || len(boundPK.KeyPaths().Slice()) != 1 || boundPK.KeyPaths().Slice()[0].String() != keyPathB {
		t.Fatalf("H3 回归：首项应为单键 boundB(%s)，实际=%#v", keyPathB, comp.Methods()[0])
	}
	if pb, has := boundPK.Passphrase().Get(); !has || pb.KeyFingerprint().String() != fpBStr {
		t.Fatalf("H3 回归：boundB 指纹失配: has=%v got=%s want=%s", has, pb.KeyFingerprint(), fpBStr)
	}
	restPK, ok := comp.Methods()[1].(*inventory.AuthPrivateKey)
	if !ok || restPK.Passphrase().IsSome() || len(restPK.KeyPaths().Slice()) != 1 || restPK.KeyPaths().Slice()[0].String() != missingKeyA.String() {
		t.Fatalf("H3 回归：次项应为未绑定 keyA，实际=%#v", comp.Methods()[1])
	}

	noPromptUI := newScriptedInteractionPort(false)
	eng2, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  rig.base.auditSink,
			Reconciler: rig.base.cluster,
			Approver:   rig.approver,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.base.clk,
			Entropy:        rig.base.rng.Fork(),
			ScopedFS:       rig.base.rootFS,
			OperatorReadFS: rig.base.readFS,
			Env:            rig.base.env,
			Interaction:    noPromptUI,
		},
		Vault: engine.VaultConfig{
			Vault:        rig.vault,
			Control:      rig.vault,
			DefaultStore: "vault",
			KnownStores:  []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   rig.invStore,
			RememberPrompted: engine.RememberNever,
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(cold): %v", err)
	}
	defer closeEngineChecked(t, eng2)

	out2, err := eng2.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "mk-h3", CLIOptions: acceptNewCLIOpts(), Command: "uptime"})
	assertExecOK(t, out2, err, "H3 cold relogin without prompt")
	noPromptUI.mu.Lock()
	secretReqCount := len(noPromptUI.secretReqs)
	noPromptUI.mu.Unlock()
	if secretReqCount != 0 {
		t.Fatalf("H3 回归：二次登录不应再次弹窗索要口令，secretCalls=%d", secretReqCount)
	}
}

type staticControlRouter struct {
	stores map[string]ports.VaultControlPort
	order  []string
}

func (r *staticControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if c, ok := r.stores[store]; ok {
		return c, nil
	}
	return nil, ports.ErrNotFound
}

func (r *staticControlRouter) ControlledStores() []string { return append([]string(nil), r.order...) }

func TestEngine_AutoRemember_MultiStoreAndRequireExplicitVaultStoreFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("multi_store_union_fail_closed", func(t *testing.T) {
		runAutoRememberStorePickCase(t, ctx, []string{"os_keychain", "offline"}, []string{"offline"}, false, false)
	})
	t.Run("require_explicit_single_store_fail_closed", func(t *testing.T) {
		runAutoRememberStorePickCase(t, ctx, []string{"offline"}, []string{"offline"}, true, false)
	})
	t.Run("single_store_dedup_union_auto_selects", func(t *testing.T) {
		runAutoRememberStorePickCase(t, ctx, []string{"offline"}, []string{"offline"}, false, true)
	})
}

func runAutoRememberStorePickCase(
	t *testing.T,
	ctx context.Context,
	knownStores, controlledStores []string,
	requireExplicit, wantSaved bool,
) {
	t.Helper()
	srv := newRememberSSHStub(t, "s3cr3t-m5", "sudo-unused")
	base := newLoopbackRigBase(t, false)
	vault := sim.NewSimVault(base.rng.Fork())
	invStore, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	ui := newScriptedInteractionPort(true)
	ui.pushSecret("s3cr3t-m5")
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)

	ctrlMap := make(map[string]ports.VaultControlPort, len(controlledStores))
	for _, s := range controlledStores {
		ctrlMap[s] = vault
	}
	var notices []domi18n.Message
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  base.auditSink,
			Reconciler: base.cluster,
			Approver:   approver,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          base.clk,
			Entropy:        base.rng.Fork(),
			ScopedFS:       base.rootFS,
			OperatorReadFS: base.readFS,
			Env:            base.env,
			Interaction:    ui,
		},
		Vault: engine.VaultConfig{
			Vault:                vault,
			ControlRouter:        &staticControlRouter{stores: ctrlMap, order: controlledStores},
			RequireExplicitStore: requireExplicit,
			KnownStores:          knownStores,
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			RememberPrompted: engine.RememberAlways,
			OnRememberNotice: func(msg domi18n.Message) {
				notices = append(notices, msg)
			},
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	out, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "ops@127.0.0.1:22985", CLIOptions: acceptNewCLIOpts(), Command: "id", RememberAlias: "m5-node",
	})
	assertExecOK(t, out, err, "M5 exec")

	_, _, lErr := eng.Inventory().LookupNode(ctx, "m5-node", engine.InventoryQueryRequest{})
	if wantSaved {
		if lErr != nil {
			t.Fatalf("单库去重并集应成功自动保存，LookupNode err=%v notices=%v", lErr, notices)
		}
		return
	}
	if !errors.Is(lErr, engine.ErrNotFound) {
		t.Fatalf("多库或 RequireExplicitVaultStore 必须失败关闭不落盘，实际 LookupNode err=%v", lErr)
	}
	foundWarn := false
	for _, n := range notices {
		if n.ID() == domi18n.KeyUCEngineRememberWarnFailed {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("期望发出非致命降级告警 KeyUCEngineRememberWarnFailed，实际 notices=%v", notices)
	}
}

func TestEngine_AutoRemember_ZeroStoreRouterAndSingleControlStoreCheck(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("zero_store_router_skips_unlock", func(t *testing.T) {
		srv := newRememberSSHStub(t, "m12-pass-1", "sudo-unused")
		base := newLoopbackRigBase(t, false)
		vault := sim.NewSimVault(base.rng.Fork())
		invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
		ui := newScriptedInteractionPort(true)
		ui.pushSecret("m12-pass-1")
		approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
		approver.SetDecision(ports.ApprovalDecisionApproved)

		eng, err := engine.New(engine.Config{
			Security: engine.SecurityConfig{
				Profile:    engine.PolicyProfileDirectOperator,
				Guardrail:  engine.DefaultGuardrailConfig(),
				AuditSink:  base.auditSink,
				Reconciler: base.cluster,
				Approver:   approver,
			},
			Runtime: engine.RuntimeConfig{
				Clock:          base.clk,
				Entropy:        base.rng.Fork(),
				ScopedFS:       base.rootFS,
				OperatorReadFS: base.readFS,
				Env:            base.env,
				Interaction:    ui,
			},
			Vault: engine.VaultConfig{
				Vault:         vault,
				ControlRouter: &staticControlRouter{},
				DefaultStore:  "os_keychain",
				KnownStores:   []string{"os_keychain"},
			},
			Storage: engine.StorageConfig{
				InventoryStore:   invStore,
				RememberPrompted: engine.RememberAlways,
			},
			Network: engine.NetworkConfig{
				DialContext: srv.dialFunc(),
			},
		})
		if err != nil {
			t.Fatalf("engine.New(zero-store router): %v", err)
		}
		defer closeEngineChecked(t, eng)

		out, err := eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "ops@127.0.0.1:22986", CLIOptions: acceptNewCLIOpts(), Command: "id", RememberAlias: "m12-router-zero",
		})
		assertExecOK(t, out, err, "M12 zero-store router exec")
		if _, _, lErr := eng.Inventory().LookupNode(ctx, "m12-router-zero", engine.InventoryQueryRequest{}); lErr != nil {
			t.Fatalf("M12 回归：零受控存储 Router 应跳过解锁并成功落盘 m12-router-zero: %v", lErr)
		}
	})

	t.Run("single_control_non_matching_store_skips_unlock", func(t *testing.T) {
		srv := newRememberSSHStub(t, "m12-pass-2", "sudo-unused")
		base := newLoopbackRigBase(t, false)
		lockedOffline := sim.NewUninitializedSimVault(base.rng.Fork())
		_ = secret.WithBytes([]byte("master-offline"), func(box *secret.SecretBox) error { return lockedOffline.Init(ctx, box) })
		_ = lockedOffline.Lock(ctx)
		keychainVault := sim.NewSimVault(base.rng.Fork())
		invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
		ui := newScriptedInteractionPort(true)
		ui.pushSecret("m12-pass-2")
		approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
		approver.SetDecision(ports.ApprovalDecisionApproved)

		eng, err := engine.New(engine.Config{
			Security: engine.SecurityConfig{
				Profile:    engine.PolicyProfileDirectOperator,
				Guardrail:  engine.DefaultGuardrailConfig(),
				AuditSink:  base.auditSink,
				Reconciler: base.cluster,
				Approver:   approver,
			},
			Runtime: engine.RuntimeConfig{
				Clock:          base.clk,
				Entropy:        base.rng.Fork(),
				ScopedFS:       base.rootFS,
				OperatorReadFS: base.readFS,
				Env:            base.env,
				Interaction:    ui,
			},
			Vault: engine.VaultConfig{
				Vault:        keychainVault,
				Control:      multiStoreStatusVaultControl{VaultControlPort: lockedOffline, stores: []string{"offline"}},
				DefaultStore: "os_keychain",
				KnownStores:  []string{"offline", "os_keychain"},
			},
			Storage: engine.StorageConfig{
				InventoryStore:   invStore,
				RememberPrompted: engine.RememberAlways,
			},
			Network: engine.NetworkConfig{
				DialContext: srv.dialFunc(),
			},
		})
		if err != nil {
			t.Fatalf("engine.New(single-control mismatch): %v", err)
		}
		defer closeEngineChecked(t, eng)

		out, err := eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "ops@127.0.0.1:22987", CLIOptions: acceptNewCLIOpts(), Command: "id", RememberAlias: "m12-single-skip",
		})
		assertExecOK(t, out, err, "M12 single-control mismatch exec")
		if _, _, lErr := eng.Inventory().LookupNode(ctx, "m12-single-skip", engine.InventoryQueryRequest{}); lErr != nil {
			t.Fatalf("M12 回归：单库 VaultControl 不匹配 DefaultVaultStore 时应跳过解锁并落盘 os_keychain: %v", lErr)
		}
		if st, sErr := lockedOffline.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
			t.Fatalf("M12 回归：无关锁定库 offline 不得被误解锁: state=%v err=%v", st.State(), sErr)
		}
	})
}
