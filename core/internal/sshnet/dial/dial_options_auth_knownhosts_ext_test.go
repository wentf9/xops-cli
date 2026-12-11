package dial_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type countingInteraction struct {
	canInteract bool
	confirmOK   bool
	secretReply string
	secretErr   error
	promptCnt   atomic.Int32
	confirmCnt  atomic.Int32
}

func (c *countingInteraction) CanInteract() bool { return c.canInteract }
func (c *countingInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	c.confirmCnt.Add(1)
	if c.confirmOK {
		return security.VerdictAllow, nil
	}
	return security.VerdictDeny, nil
}
func (c *countingInteraction) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrUnsupported
}
func (c *countingInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (c *countingInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	c.promptCnt.Add(1)
	if c.secretErr != nil {
		return c.secretErr
	}
	return secret.WithBytes([]byte(c.secretReply), func(box *secret.SecretBox) error { return fn(box) })
}

type recordingAgentPort struct {
	base      *testSignerPort
	mu        sync.Mutex
	calls     int
	seenSpecs []algebraic.Option[inventory.AgentSpec]
}

func (a *recordingAgentPort) DialAgent(context.Context, algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (a *recordingAgentPort) ListAgentKeys(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	a.mu.Lock()
	a.calls++
	a.seenSpecs = append(a.seenSpecs, spec)
	a.mu.Unlock()
	return a.base.ListAgentKeys(ctx, spec)
}
func (a *recordingAgentPort) SignWithAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec], fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
	return a.base.SignWithAgent(ctx, spec, fp, algo, data)
}

type keepAliveSpyConn struct {
	net.Conn
	mu        sync.Mutex
	keepAlive []bool
}

func (c *keepAliveSpyConn) SetKeepAlive(v bool) error {
	c.mu.Lock()
	c.keepAlive = append(c.keepAlive, v)
	c.mu.Unlock()
	return nil
}

func TestDial_LazyPasswordCallbackBehavior(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "lazy-pw.example.test", 22)
	goodKey, _, _, goodPub := generateTestEd25519Key(t, "")
	wrongKey, _, _, wrongPub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.password = "lazy-secret-pass"
	srv.authorizedPubs = []ssh.PublicKey{goodKey.PublicKey()}
	if err := db.RecordHostKey(ctx, ep, srvPub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}
	layerStrict := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes)

	inter := &countingInteraction{canInteract: true, secretReply: "lazy-secret-pass"}
	dGood, _ := dial.NewDialer(dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: goodKey, pub: goodPub},
		Interaction: inter, DialContext: srv.dialFunc(),
	})
	dFallback, _ := dial.NewDialer(dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: wrongKey, pub: wrongPub},
		Interaction: inter, DialContext: srv.dialFunc(),
	})
	comp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), inventory.NewAuthPasswordPrompt()))

	t.Run("agent_succeeds_without_triggering_password_prompt", func(t *testing.T) {
		inter.promptCnt.Store(0)
		assertDialSucceeds(t, ctx, dGood, ep, comp, layerStrict)
		if got := inter.promptCnt.Load(); got != 0 {
			t.Fatalf("Agent 先行成功时严禁触发 PromptSecret，实际触发 %d 次", got)
		}
	})

	t.Run("agent_rejected_falls_back_lazily_to_password_prompt", func(t *testing.T) {
		inter.promptCnt.Store(0)
		assertDialSucceeds(t, ctx, dFallback, ep, comp, layerStrict)
		if got := inter.promptCnt.Load(); got != 1 {
			t.Fatalf("回退至惰性密码回调应恰好触发 1 次 PromptSecret，实际 %d 次", got)
		}
	})

	t.Run("standalone_password_prompt_prompts_once", func(t *testing.T) {
		inter.promptCnt.Store(0)
		assertDialSucceeds(t, ctx, dFallback, ep, inventory.NewAuthPasswordPrompt(), layerStrict)
		if got := inter.promptCnt.Load(); got != 1 {
			t.Fatalf("单独交互式口令应触发 1 次 PromptSecret，实际 %d 次", got)
		}
	})

	t.Run("batch_mode_or_no_interaction_fails_closed_solo_and_skips_in_composite", func(t *testing.T) {
		layerBatch := layerStrict.WithBatchMode(true)
		hopSolo, digSolo := mustSingleHopPlan(t, ep, inventory.NewAuthPasswordPrompt(), layerBatch)
		if _, err := dGood.DialHop(ctx, hopSolo, digSolo, nil); !errors.Is(err, ports.ErrAuthFailed) {
			t.Fatalf("BatchMode 下单独 AuthPasswordPrompt 须返回 ErrAuthFailed，实际 %v", err)
		}
		compPwFirst, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](inventory.NewAuthPasswordPrompt(), mustAgentAuth(t)))
		assertDialSucceeds(t, ctx, dGood, ep, compPwFirst, layerBatch)

		dNoInter, _ := dial.NewDialer(dial.Config{HostTrust: db, Agent: &testSignerPort{signer: goodKey, pub: goodPub}, DialContext: srv.dialFunc()})
		hopNoInter, digNoInter := mustSingleHopPlan(t, ep, inventory.NewAuthPasswordPrompt(), layerStrict)
		if _, err := dNoInter.DialHop(ctx, hopNoInter, digNoInter, nil); !errors.Is(err, ports.ErrAuthFailed) {
			t.Fatalf("Interaction==nil 时单独 AuthPasswordPrompt 须返回 ErrAuthFailed，实际 %v", err)
		}
		assertDialSucceeds(t, ctx, dNoInter, ep, compPwFirst, layerStrict)
	})
}

func TestDial_AddressFamilyAndTCPKeepAlive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "af-ka.example.test", 22)
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}
	_ = db.RecordHostKey(ctx, ep, srvPub, option.UnsetKnownHostsList())

	var seenNet string
	var spy *keepAliveSpyConn
	d, _ := dial.NewDialer(dial.Config{
		HostTrust: db,
		Agent:     &testSignerPort{signer: key, pub: pub},
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			seenNet = network
			raw, err := srv.dialFunc()(c, network, addr)
			if err != nil {
				return nil, err
			}
			spy = &keepAliveSpyConn{Conn: raw}
			return spy, nil
		},
	})
	for _, tc := range []struct {
		af      option.AddressFamily
		wantNet string
		ka      bool
	}{
		{option.AddressFamilyInet, "tcp4", true},
		{option.AddressFamilyInet6, "tcp6", false},
		{option.AddressFamilyAny, "tcp", true},
	} {
		layer := option.UnsetOptionLayer().
			WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
			WithAddressFamily(tc.af).
			WithTCPKeepAlive(tc.ka)
		assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), layer)
		if seenNet != tc.wantNet {
			t.Fatalf("AddressFamily(%s) 拨号网络 = %q，期望 %q", tc.af, seenNet, tc.wantNet)
		}
		if len(spy.keepAlive) != 1 || spy.keepAlive[0] != tc.ka {
			t.Fatalf("TCPKeepAlive(%v) 观测结果 = %v", tc.ka, spy.keepAlive)
		}
	}
}

func TestDial_AuthMethodFilteringAndPreferredOrder(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "auth-policy.example.test", 22)
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}
	srv.password = "policy-pass"
	_ = db.RecordHostKey(ctx, ep, srvPub, option.UnsetKnownHostsList())

	vault := sim.NewSimVault(sim.NewSeededRand(141))
	passRef := tck.MustRef(t, "sim", "auth-policy-pass")
	putSimSecret(t, ctx, vault, passRef, "policy-pass")
	recAgent := &recordingAgentPort{base: &testSignerPort{signer: key, pub: pub}}
	d, _ := dial.NewDialer(dial.Config{HostTrust: db, Vault: vault, Agent: recAgent, DialContext: srv.dialFunc()})

	comp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), mustPasswordAuth(t, passRef)))
	baseLayer := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes)

	t.Run("pubkey_disabled_falls_back_to_password_without_touching_agent", func(t *testing.T) {
		recAgent.calls = 0
		assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithPubkeyAuthentication(false))
		if recAgent.calls != 0 {
			t.Fatalf("PubkeyAuthentication=false 严禁调用 ListAgentKeys，实际 %d 次", recAgent.calls)
		}
	})

	t.Run("password_disabled_fails_closed", func(t *testing.T) {
		hopNoPw, digNoPw := mustSingleHopPlan(t, ep, mustPasswordAuth(t, passRef), baseLayer.WithPasswordAuthentication(false))
		if _, err := d.DialHop(ctx, hopNoPw, digNoPw, nil); !errors.Is(err, ports.ErrAuthFailed) {
			t.Fatalf("PasswordAuthentication=false 须返回 ErrAuthFailed，实际 %v", err)
		}
	})

	t.Run("kbd_interactive_disabled_fails_closed", func(t *testing.T) {
		rule, _ := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "login", PromptPattern: "password:"})
		kiAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))
		hopNoKI, digNoKI := mustSingleHopPlan(t, ep, kiAuth, baseLayer.WithKbdInteractiveAuthentication(false))
		if _, err := d.DialHop(ctx, hopNoKI, digNoKI, nil); !errors.Is(err, ports.ErrAuthFailed) {
			t.Fatalf("KbdInteractiveAuthentication=false 须返回 ErrAuthFailed，实际 %v", err)
		}
	})

	t.Run("preferred_authentications_filtering_and_order", func(t *testing.T) {
		prefPwOnly, _ := option.ParsePreferredAuthentications("password")
		recAgent.calls = 0
		assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithPreferredAuthentications(prefPwOnly))
		if recAgent.calls != 0 {
			t.Fatalf("PreferredAuthentications=password 不应编译 publickey Agent，实际调用 %d 次", recAgent.calls)
		}
		hopMismatch, digMismatch := mustSingleHopPlan(t, ep, mustAgentAuth(t), baseLayer.WithPreferredAuthentications(prefPwOnly))
		if _, err := d.DialHop(ctx, hopMismatch, digMismatch, nil); !errors.Is(err, ports.ErrAuthFailed) {
			t.Fatalf("PreferredAuthentications 无交集须返回 ErrAuthFailed，实际 %v", err)
		}
		inter := &countingInteraction{canInteract: true, secretReply: "policy-pass"}
		dOrder, _ := dial.NewDialer(dial.Config{HostTrust: db, Agent: recAgent, Interaction: inter, DialContext: srv.dialFunc()})
		compLazy, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), inventory.NewAuthPasswordPrompt()))
		prefPwFirst, _ := option.ParsePreferredAuthentications("password,publickey")
		assertDialSucceeds(t, ctx, dOrder, ep, compLazy, baseLayer.WithPreferredAuthentications(prefPwFirst))
		if inter.promptCnt.Load() != 1 {
			t.Fatalf("PreferredAuthentications=password,publickey 应优先执行 password（触发 1 次 PromptSecret），实际 %d 次", inter.promptCnt.Load())
		}
	})
}

func TestDial_IdentityAgentOptions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "id-agent.example.test", 22)
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}
	srv.password = "fallback-pass"
	_ = db.RecordHostKey(ctx, ep, srvPub, option.UnsetKnownHostsList())

	vault := sim.NewSimVault(sim.NewSeededRand(142))
	passRef := tck.MustRef(t, "sim", "id-agent-pass")
	putSimSecret(t, ctx, vault, passRef, "fallback-pass")
	recAgent := &recordingAgentPort{base: &testSignerPort{signer: key, pub: pub}}
	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation", LocalUser: "alice", LocalUID: "1000", HomeDir: "/home/alice",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	env := sim.NewSimEnvPort(map[string]string{
		"CUSTOM_AGENT":    "/run/user/1000/custom.sock",
		"XDG_RUNTIME_DIR": "/run/user/1000",
	}, localID)
	d, _ := dial.NewDialer(dial.Config{HostTrust: db, Vault: vault, Agent: recAgent, Env: env, DialContext: srv.dialFunc()})
	baseLayer := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes)

	t.Run("identity_agent_none_falls_back_to_password", func(t *testing.T) {
		recAgent.calls = 0
		comp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), mustPasswordAuth(t, passRef)))
		assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithIdentityAgent(option.DisabledIdentityAgent()))
		if recAgent.calls != 0 {
			t.Fatalf("IdentityAgent=none 严禁调用 Agent，实际 %d 次", recAgent.calls)
		}
	})

	t.Run("identity_agent_ssh_auth_sock_clears_explicit_spec", func(t *testing.T) {
		explicitSpec, _ := inventory.ParseAgentSpec("/tmp/old.sock")
		explicitAgent, _ := inventory.NewAuthAgent(algebraic.Some(explicitSpec))
		assertDialSucceeds(t, ctx, d, ep, explicitAgent, baseLayer.WithIdentityAgent(option.SSHAuthSockIdentityAgent()))
		if last := recAgent.seenSpecs[len(recAgent.seenSpecs)-1]; last.IsSome() {
			t.Fatalf("IdentityAgent=SSH_AUTH_SOCK 须透传 None，实际 %v", last)
		}
	})

	t.Run("identity_agent_dollar_env_expansion", func(t *testing.T) {
		iaEnv, _ := option.ParseIdentityAgent("$CUSTOM_AGENT")
		assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), baseLayer.WithIdentityAgent(iaEnv))
		if got, ok := recAgent.seenSpecs[len(recAgent.seenSpecs)-1].Get(); !ok || got.String() != "/run/user/1000/custom.sock" {
			t.Fatalf("IdentityAgent=$CUSTOM_AGENT 透传异常: (%v, %v)", got, ok)
		}
	})

	t.Run("identity_agent_tilde_tokens_and_braced_env_expansion", func(t *testing.T) {
		iaTpl, _ := option.ParseIdentityAgent("~/.ssh/agent-%h-%p.sock")
		assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), baseLayer.WithIdentityAgent(iaTpl))
		if got, ok := recAgent.seenSpecs[len(recAgent.seenSpecs)-1].Get(); !ok || got.String() != "/home/alice/.ssh/agent-id-agent.example.test-22.sock" {
			t.Fatalf("IdentityAgent 模板展开异常: (%v, %v)", got, ok)
		}
		iaBrace, _ := option.ParseIdentityAgent("${XDG_RUNTIME_DIR}/ssh-agent.sock")
		assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), baseLayer.WithIdentityAgent(iaBrace))
		if got, ok := recAgent.seenSpecs[len(recAgent.seenSpecs)-1].Get(); !ok || got.String() != "/run/user/1000/ssh-agent.sock" {
			t.Fatalf("IdentityAgent ${ENV} 展开异常: (%v, %v)", got, ok)
		}
	})
}

func TestDial_GlobalKnownHostsHashAndVerifyHostKeyDNS(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, userDir := newRealKnownHostsDB(t)
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}

	dBasic, _ := dial.NewDialer(dial.Config{HostTrust: db, Agent: &testSignerPort{signer: key, pub: pub}, DialContext: srv.dialFunc()})

	t.Run("global_known_hosts_file_trusted_when_user_file_none", func(t *testing.T) {
		globalDirRaw := filepath.Join(t.TempDir(), "etc-ssh")
		_ = os.MkdirAll(globalDirRaw, 0o755)
		globalFile := filepath.Join(globalDirRaw, "ssh_known_hosts")
		epGlobal := tck.MustEndpoint(t, "global-dial.example.test", 22)
		line := "global-dial.example.test " + srvPub.Algorithm() + " " + base64.StdEncoding.EncodeToString(srvPub.WireBlob()) + "\n"
		if err := os.WriteFile(globalFile, []byte(line), 0o644); err != nil {
			t.Fatalf("WriteFile(global): %v", err)
		}
		globalList, _ := option.ParseKnownHostsList([]string{globalFile})
		layerGlobal := option.UnsetOptionLayer().
			WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
			WithUserKnownHostsFiles(option.DisabledKnownHostsList()).
			WithGlobalKnownHostsFiles(globalList)
		assertDialSucceeds(t, ctx, dBasic, epGlobal, mustAgentAuth(t), layerGlobal)
	})

	t.Run("hash_known_hosts_writes_hashed_entry_without_plaintext_hostname", func(t *testing.T) {
		epHash := tck.MustEndpoint(t, "hash-dial.example.test", 22)
		layerHash := option.UnsetOptionLayer().
			WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew).
			WithHashKnownHosts(true)
		assertDialSucceeds(t, ctx, dBasic, epHash, mustAgentAuth(t), layerHash)
		khDest, _ := pathalg.ParseLocalRootedDest("known_hosts")
		var khBytes []byte
		_ = osfs.NewScopedRootFS().WithRoot(userDir, func(root ports.RootHandle) error {
			lim, _ := ports.NewReadLimits(1 << 20)
			var rErr error
			khBytes, rErr = root.ReadAllBounded(khDest, lim)
			return rErr
		})
		if strings.Contains(string(khBytes), "hash-dial.example.test") || !strings.Contains(string(khBytes), "|1|") {
			t.Fatalf("hash_known_hosts=true 应写入 |1| 哈希且不含明文主机名，实际: %q", string(khBytes))
		}
	})

	t.Run("verify_host_key_dns_modes_no_yes_ask", func(t *testing.T) {
		assertVerifyHostKeyDNSModes(t, ctx, srv, srvPub, key, pub)
	})
}

func assertVerifyHostKeyDNSModes(t *testing.T, ctx context.Context, srv *loopbackSSHSpec, srvPub ports.PublicKeyInfo, key ssh.Signer, pub ports.PublicKeyInfo) {
	t.Helper()
	sshfp := sim.NewSimDNSResolver(nil)
	epDNS := tck.MustEndpoint(t, "dns-dial.example.test", 22)
	sum256 := sha256.Sum256(srvPub.WireBlob())
	goodRec, _ := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})
	sshfp.SetRecords(epDNS.Host(), goodRec)
	inter := &countingInteraction{canInteract: true, confirmOK: true}
	dDNS, _ := dial.NewDialer(dial.Config{
		HostTrust:   sim.NewSimHostTrust(),
		DNSResolver: sshfp,
		Agent:       &testSignerPort{signer: key, pub: pub},
		Interaction: inter,
		DialContext: srv.dialFunc(),
	})
	hopNo, digNo := mustSingleHopPlan(t, epDNS, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSNo))
	if _, err := dDNS.DialHop(ctx, hopNo, digNo, nil); !errors.Is(err, ports.ErrHostKeyUnknown) {
		t.Fatalf("VerifyHostKeyDNS=no 下未知主机须返回 ErrHostKeyUnknown，实际 %v", err)
	}
	assertDialSucceeds(t, ctx, dDNS, epDNS, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true))
	if inter.confirmCnt.Load() != 0 {
		t.Fatalf("VerifyHostKeyDNS=yes 自动信任不应弹窗，实际 %d 次", inter.confirmCnt.Load())
	}
	epDNSAsk := tck.MustEndpoint(t, "dns-ask.example.test", 22)
	sshfp.SetRecords(epDNSAsk.Host(), goodRec)
	assertDialSucceeds(t, ctx, dDNS, epDNSAsk, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAsk).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSAsk))
	if inter.confirmCnt.Load() != 1 {
		t.Fatalf("VerifyHostKeyDNS=ask 匹配仍应触发 1 次 Confirm，实际 %d 次", inter.confirmCnt.Load())
	}
}
