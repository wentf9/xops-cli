package engine_test

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_ManagedNodeConnectViaUserHostPortUsesSavedVaultPassword(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	vault := sim.NewSimVault(rig.rng.Fork())
	pwRef, err := secret.NewRef("vault", "vm39-root-pw")
	if err != nil {
		t.Fatalf("secret.NewRef: %v", err)
	}
	const wantPassword = "saved-root-pass-10039"
	if err := secret.WithBytes([]byte(wantPassword), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, pwRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}

	pwSrv := newPasswordOnlySSHStub(t, "root", wantPassword)
	eng := mustNewPasswordManagedEngine(t, rig, vault, pwSrv)
	defer closeEngineChecked(t, eng)

	seedSavedPasswordNode(t, ctx, eng, "prod-vm39", "h-vm39", "10.0.0.1:10039", "id-vm39-root", "root", pwRef)

	acceptCLI := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew)
	assertDirectPasswordRunSSHSucceeds(t, ctx, eng, "root@10.0.0.1:10039", acceptCLI)
	assertDirectPasswordRunSSHSucceeds(t, ctx, eng, "root@10.0.0.1", acceptCLI.WithPort(10039))
	assertMCPResolveAndAmbiguityContract(t, ctx, eng)
}

func assertDirectPasswordRunSSHSucceeds(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	targetSpec string,
	cliOpts option.OptionLayer,
) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	out, err := eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI:     true,
		TargetSpec:      targetSpec,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
		CommandArgs:     []string{"ls"},
		Stdout:          &stdout,
		Stderr:          &stderr,
	})
	comp, ok := out.(*execution.OutcomeCompleted)
	if err != nil || !ok || !comp.Succeeded() {
		t.Fatalf("RunExplicitSSHSession(%q) 应复用 Vault 密码免交互成功: err=%v out=%+v stderr=%q", targetSpec, err, out, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ls-ok:root") {
		t.Fatalf("RunExplicitSSHSession(%q) 输出异常: stdout=%q", targetSpec, stdout.String())
	}
}

func assertMCPResolveAndAmbiguityContract(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	mcpSrv, err := eng.NewMCPServer(engine.MCPConfig{})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	defer func() { _ = mcpSrv.Close(ctx) }()

	res, body := callEngineMCPTool(t, mcpSrv, 1, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "root@10.0.0.1:10039",
	})
	if res.IsError {
		t.Fatalf("MCP nodes.resolve(root@10.0.0.1:10039) 失败: %+v", body)
	}
	if fmt.Sprint(body["node_id"]) != "prod-vm39" || fmt.Sprint(body["origin_kind"]) != option.OriginManaged.String() {
		t.Fatalf("MCP nodes.resolve 期望 prod-vm39 (managed)，实际=%+v", body)
	}

	dupNodeID, _ := inventory.ParseNodeID("prod-vm39-dup")
	hostID, _ := inventory.ParseHostID("h-vm39")
	identID, _ := inventory.ParseIdentityID("id-vm39-root")
	dupNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: dupNodeID, HostRef: hostID, IdentityRef: algebraic.Some(identID), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(dup): %v", err)
	}
	if _, err := eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: dupNode}); err != nil {
		t.Fatalf("CreateNode(dup): %v", err)
	}

	if _, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "root@10.0.0.1:10039"}); !errors.Is(err, engine.ErrAmbiguousTarget) || !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("Engine ResolveTarget 歧义期望 ErrAmbiguousTarget + ErrInvalidRequest，实际=%v", err)
	}
	resAmb, bodyAmb := callEngineMCPTool(t, mcpSrv, 2, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "root@10.0.0.1:10039",
	})
	if !resAmb.IsError || fmt.Sprint(bodyAmb["code"]) != "invalid_params" {
		t.Fatalf("MCP nodes.resolve 歧义期望 invalid_params，实际 isErr=%v body=%+v", resAmb.IsError, bodyAmb)
	}
}

func seedSavedPasswordNode(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	nodeRaw, hostRaw, epRaw, identRaw, userRaw string,
	pwRef secret.Ref,
) {
	t.Helper()
	hID, _ := inventory.ParseHostID(hostRaw)
	ep, _ := netaddr.ParseEndpoint(epRaw)
	hostObj, err := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	iID, _ := inventory.ParseIdentityID(identRaw)
	u, _ := option.ParseUsername(userRaw)
	auth, err := inventory.NewAuthPassword(pwRef)
	if err != nil {
		t.Fatalf("NewAuthPassword: %v", err)
	}
	identObj, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nID, _ := inventory.ParseNodeID(nodeRaw)
	nodeObj, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if _, err := eng.Inventory().UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: hostObj, Identity: algebraic.Some(identObj), Node: nodeObj,
	}); err != nil {
		t.Fatalf("UpsertManagedNodeBundle: %v", err)
	}
}

func mustNewPasswordManagedEngine(
	t *testing.T,
	rig *loopbackEngineRig,
	vault *sim.SimVault,
	srv *passwordOnlySSHStub,
) *engine.Engine {
	t.Helper()
	invStore, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  rig.auditSink,
			Reconciler: rig.cluster,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.clk,
			Entropy:        rig.rng.Fork(),
			ScopedFS:       rig.rootFS,
			OperatorReadFS: rig.readFS,
			Env:            rig.env,
			Interaction:    nil,
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			Control:     vault,
			KnownStores: []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng
}

type passwordOnlySSHStub struct {
	hostSigner ssh.Signer
	wantUser   string
	wantPass   string
}

func newPasswordOnlySSHStub(t *testing.T, wantUser, wantPass string) *passwordOnlySSHStub {
	t.Helper()
	hostSigner, _ := generateEd25519TestSigner(t)
	return &passwordOnlySSHStub{hostSigner: hostSigner, wantUser: wantUser, wantPass: wantPass}
}

func (s *passwordOnlySSHStub) dialFunc() engine.DialContextFunc {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		if addr != "10.0.0.1:10039" {
			return nil, ports.ErrDialFailed
		}
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		nursery, err := conc.NewNursery(context.Background())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		done := make(chan struct{})
		if gErr := nursery.Go(func(context.Context) error {
			defer close(done)
			defer func() { _ = ln.Close() }()
			srvConn, aErr := ln.Accept()
			_ = ln.Close()
			if aErr != nil {
				return nil
			}
			s.serveConn(srvConn)
			return nil
		}); gErr != nil {
			_ = ln.Close()
			_ = nursery.Close()
			return nil, gErr
		}
		var nd net.Dialer
		cliConn, dErr := nd.DialContext(ctx, "tcp", ln.Addr().String())
		if dErr != nil {
			_ = ln.Close()
			<-done
			_ = nursery.Close()
			return nil, dErr
		}
		return &syncCloseNetConn{Conn: cliConn, done: done, nursery: nursery}, nil
	}
}

func (s *passwordOnlySSHStub) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == s.wantUser && subtle.ConstantTimeCompare(pass, []byte(s.wantPass)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, ports.ErrAuthFailed
		},
	}
	cfg.AddHostKey(s.hostSigner)
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			ssh.DiscardRequests(reqs)
			return nil
		}); gErr != nil {
			return gErr
		}
		for nc := range chans {
			if nc.ChannelType() != "session" {
				_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			ch, chReqs, aErr := nc.Accept()
			if aErr != nil {
				continue
			}
			s.serveSession(ch, chReqs, sConn.User())
		}
		return nil
	})
}

func (s *passwordOnlySSHStub) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request, user string) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		_, _ = fmt.Fprintf(ch, "ls-ok:%s\n", user)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
		return
	}
}
