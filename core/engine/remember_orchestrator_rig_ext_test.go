package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type rememberSSHStub struct {
	hostSigner     ssh.Signer
	password       string
	authorizedPubs []ssh.PublicKey
	sudoPassword   string
	sudoExitCode   atomic.Uint32

	dialCount atomic.Int32
	execCount atomic.Int32
	privCount atomic.Int32
}

func newRememberSSHStub(t *testing.T, loginPass, sudoPass string, authorizedPubs ...ssh.PublicKey) *rememberSSHStub {
	t.Helper()
	hostSigner, _ := generateEd25519TestSigner(t)
	return &rememberSSHStub{
		hostSigner:     hostSigner,
		password:       loginPass,
		authorizedPubs: authorizedPubs,
		sudoPassword:   sudoPass,
	}
}

func (s *rememberSSHStub) dialFunc() engine.DialContextFunc {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return s.dialOnDemand(ctx)
	}
}

func (s *rememberSSHStub) dialOnDemand(ctx context.Context) (net.Conn, error) {
	s.dialCount.Add(1)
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
		srvConn, aErr := ln.Accept()
		_ = ln.Close()
		if aErr != nil {
			return nil
		}
		s.serveConn(srvConn)
		return nil
	}); gErr != nil {
		_ = ln.Close()
		_ = srvNursery.Close()
		return nil, gErr
	}
	var nd net.Dialer
	cliConn, dErr := nd.DialContext(ctx, "tcp", ln.Addr().String())
	if dErr != nil {
		_ = ln.Close()
		<-done
		_ = srvNursery.Close()
		return nil, dErr
	}
	return &syncCloseNetConn{Conn: cliConn, done: done, nursery: srvNursery}, nil
}

func (s *rememberSSHStub) buildServerConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{}
	if s.password != "" {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == s.password {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad password")
		}
	}
	if len(s.authorizedPubs) > 0 {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			presented := key.Marshal()
			for _, allowed := range s.authorizedPubs {
				if bytes.Equal(presented, allowed.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("unauthorized public key")
		}
	}
	cfg.AddHostKey(s.hostSigner)
	return cfg
}

func (s *rememberSSHStub) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	sConn, chans, reqs, err := ssh.NewServerConn(raw, s.buildServerConfig())
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()

	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			for req := range reqs {
				replyReq(req, req.Type == "keepalive@openssh.com")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		for newCh := range chans {
			ch := newCh
			if gErr := n.Go(func(context.Context) error {
				s.handleChannel(ch)
				return nil
			}); gErr != nil {
				_ = ch.Reject(ssh.ResourceShortage, "nursery stopped")
			}
		}
		return nil
	})
}

func (s *rememberSSHStub) handleChannel(newCh ssh.NewChannel) {
	if newCh.ChannelType() != "session" {
		_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel")
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for req := range reqs {
			s.dispatchSessionReq(n, ch, req)
		}
		return nil
	})
}

func (s *rememberSSHStub) dispatchSessionReq(n *conc.Nursery, ch ssh.Channel, req *ssh.Request) {
	switch req.Type {
	case "env":
		replyReq(req, true)
	case "exec":
		var p struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &p)
		replyReq(req, true)
		_ = n.Go(func(context.Context) error {
			s.runExec(ch, p.Command)
			return nil
		})
	default:
		replyReq(req, false)
	}
}

func (s *rememberSSHStub) runExec(ch ssh.Channel, cmd string) {
	defer func() { _ = ch.Close() }()
	switch {
	case strings.Contains(cmd, "__XOPS_DIALECT_POSIX__"):
		_, _ = io.WriteString(ch, "__XOPS_DIALECT_POSIX__:Linux:/bin/bash\n")
		sendChannelExitStatus(ch, 0)
	case strings.Contains(cmd, "__XOPS_INTERP_END__"):
		_, _ = io.WriteString(ch, "__XOPS_INTERP__:bash\n__XOPS_INTERP__:sh\n__XOPS_INTERP_END__\n")
		sendChannelExitStatus(ch, 0)
	case strings.Contains(cmd, "sudo -S -p "):
		s.privCount.Add(1)
		s.runSudoExec(ch, cmd)
	default:
		s.execCount.Add(1)
		_, _ = io.WriteString(ch, "ok:"+cmd+"\n")
		sendChannelExitStatus(ch, 0)
	}
}

func (s *rememberSSHStub) runSudoExec(ch ssh.Channel, cmd string) {
	promptTok, ok1 := extractBracketToken(cmd, "[xops-priv-prompt-")
	readyTok, ok2 := extractBracketToken(cmd, "[xops-priv-ready-")
	if !ok1 || !ok2 {
		_, _ = io.WriteString(ch.Stderr(), "missing sudo handshake tokens\n")
		sendChannelExitStatus(ch, 1)
		return
	}
	_, _ = io.WriteString(ch.Stderr(), promptTok)
	line, err := bufio.NewReader(ch).ReadString('\n')
	if err != nil || strings.TrimRight(line, "\r\n") != s.sudoPassword {
		_, _ = io.WriteString(ch.Stderr(), "Sorry, try again.\n")
		sendChannelExitStatus(ch, 1)
		return
	}
	_, _ = io.WriteString(ch.Stderr(), readyTok)
	_, _ = io.WriteString(ch, "uid=0(root)\n")
	sendChannelExitStatus(ch, s.sudoExitCode.Load())
}

func writeEncryptedTestKeyInRoot(
	t *testing.T,
	rootFS ports.ScopedRootFS,
	dir pathalg.LocalDir,
	name string,
	passphrase string,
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
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKeyWithPassphrase: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := rootFS.EnsureRoot(dir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%s): %v", dir, err)
	}
	dest, err := pathalg.ParseLocalRootedDest(name)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%s): %v", name, err)
	}
	if err := rootFS.WithRoot(dir, func(r ports.RootHandle) error {
		return r.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(pemBytes)
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入加密私钥 %s 失败: %v", name, err)
	}
	fullDir, err := dir.JoinComponent(name)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", name, err)
	}
	return signer.PublicKey(), fullDir.String(), ssh.FingerprintSHA256(signer.PublicKey())
}

type rememberRigOpt struct {
	profile          engine.PolicyProfile
	rememberMode     engine.RememberPromptedMode
	nilInteraction   bool
	nonInteractiveUI bool
	initAndLockVault string
}

type rememberRig struct {
	base     *loopbackEngineRig
	vault    *sim.SimVault
	invStore *sim.SimInventoryStore
	ui       *scriptedInteractionPort
	approver *sim.SimApprovalPort
	diagSink *sim.SimDiagnosticSink
	srv      *rememberSSHStub
	eng      *engine.Engine

	noticeMu sync.Mutex
	notices  []domi18n.Message
}

func newRememberRig(t *testing.T, srv *rememberSSHStub, opt rememberRigOpt) *rememberRig {
	t.Helper()
	base := newLoopbackRigBase(t, false)
	var vault *sim.SimVault
	if opt.initAndLockVault != "" {
		vault = sim.NewUninitializedSimVault(base.rng.Fork())
		ctx := context.Background()
		if err := secret.WithBytes([]byte(opt.initAndLockVault), func(box *secret.SecretBox) error {
			return vault.Init(ctx, box)
		}); err != nil {
			t.Fatalf("vault.Init: %v", err)
		}
		if err := vault.Lock(ctx); err != nil {
			t.Fatalf("vault.Lock: %v", err)
		}
	} else {
		vault = sim.NewSimVault(base.rng.Fork())
	}
	invStore, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	var ui *scriptedInteractionPort
	var uiPort ports.InteractionPort
	if !opt.nilInteraction {
		ui = newScriptedInteractionPort(!opt.nonInteractiveUI)
		uiPort = ui
	}
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	diagSink := sim.NewSimDiagnosticSink()

	profile := opt.profile
	if !profile.IsValid() {
		profile = engine.PolicyProfileDirectOperator
	}
	r := &rememberRig{
		base: base, vault: vault, invStore: invStore, ui: ui,
		approver: approver, diagSink: diagSink, srv: srv,
	}
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    profile,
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
			Interaction:    uiPort,
			DiagnosticSink: diagSink,
		},
		Vault: engine.VaultConfig{
			Vault:        vault,
			Control:      multiStoreStatusVaultControl{VaultControlPort: vault, stores: []string{"vault"}},
			DefaultStore: "vault",
			KnownStores:  []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			RememberPrompted: opt.rememberMode,
			OnRememberNotice: func(msg domi18n.Message) {
				r.noticeMu.Lock()
				r.notices = append(r.notices, msg)
				r.noticeMu.Unlock()
			},
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(rememberRig): %v", err)
	}
	r.eng = eng
	return r
}

func (r *rememberRig) close(t *testing.T) {
	t.Helper()
	closeEngineChecked(t, r.eng)
}

func (r *rememberRig) noticeKeys() []domi18n.MessageID {
	r.noticeMu.Lock()
	defer r.noticeMu.Unlock()
	keys := make([]domi18n.MessageID, 0, len(r.notices))
	for _, m := range r.notices {
		keys = append(keys, m.ID())
	}
	return keys
}

func (r *rememberRig) resetNotices() {
	r.noticeMu.Lock()
	r.notices = nil
	r.noticeMu.Unlock()
}

func assertVaultSecretEquals(t *testing.T, ctx context.Context, v *sim.SimVault, ref secret.Ref, want string) {
	t.Helper()
	var matched bool
	if err := v.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
			matched = box.Equal(wantBox)
			return nil
		})
	}); err != nil {
		t.Fatalf("WithSecret(%s): %v", ref.String(), err)
	}
	if !matched {
		t.Fatalf("Vault 凭据 %s 明文与期望不匹配", ref.String())
	}
}

func mustCreateManagedNodeForRemember(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	nodeIDStr, epStr, userStr string,
	auth inventory.AuthMethod,
) {
	t.Helper()
	ep, err := netaddr.ParseEndpoint(epStr)
	if err != nil {
		t.Fatalf("ParseEndpoint(%s): %v", epStr, err)
	}
	hostID, _ := inventory.ParseHostID("host-" + nodeIDStr)
	host, err := inventory.NewHost(inventory.HostSpec{ID: hostID, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if _, err := eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: host}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	identID, _ := inventory.ParseIdentityID("id-" + nodeIDStr)
	user, _ := option.ParseUsername(userStr)
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if _, err := eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	nid, _ := inventory.ParseNodeID(nodeIDStr)
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hostID, IdentityRef: algebraic.Some(identID), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if _, err := eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: node}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
}

func mustRememberCmdPlan(t *testing.T, cmd string) execution.CommandPlan {
	t.Helper()
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: cmd,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	return cmdPlan
}

func mustRememberSudoReq(t *testing.T, cmd string) engine.PrivilegeRequest {
	t.Helper()
	privReq, err := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{
		Method:  engine.PrivilegeMethodSudo,
		Command: mustRememberCmdPlan(t, cmd),
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	return privReq
}
