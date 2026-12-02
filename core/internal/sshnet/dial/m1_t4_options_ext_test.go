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

// PromptSecret 计数并经 SecretBox 同步借出测试口令。
//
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

	// 1. AuthComposite([Agent(有效), AuthPasswordPrompt])：Agent 先行成功时严禁误弹口令框。
	inter := &countingInteraction{canInteract: true, secretReply: "lazy-secret-pass"}
	dGood, _ := dial.NewDialer(dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: goodKey, pub: goodPub},
		Interaction: inter, DialContext: srv.dialFunc(),
	})
	comp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), inventory.NewAuthPasswordPrompt()))
	assertDialSucceeds(t, ctx, dGood, ep, comp, layerStrict)
	if got := inter.promptCnt.Load(); got != 0 {
		t.Fatalf("Agent 先行成功时严禁触发 PromptSecret，实际触发 %d 次", got)
	}

	// 2. AuthComposite([Agent(被拒), AuthPasswordPrompt])：公钥被拒后惰性触发 1 次 PromptSecret 并认证成功。
	dFallback, _ := dial.NewDialer(dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: wrongKey, pub: wrongPub},
		Interaction: inter, DialContext: srv.dialFunc(),
	})
	assertDialSucceeds(t, ctx, dFallback, ep, comp, layerStrict)
	if got := inter.promptCnt.Load(); got != 1 {
		t.Fatalf("回退至惰性密码回调应恰好触发 1 次 PromptSecret，实际 %d 次", got)
	}

	// 3. 单独使用 AuthPasswordPrompt 时按需采集口令成功。
	inter.promptCnt.Store(0)
	assertDialSucceeds(t, ctx, dFallback, ep, inventory.NewAuthPasswordPrompt(), layerStrict)
	if got := inter.promptCnt.Load(); got != 1 {
		t.Fatalf("单独交互式口令应触发 1 次 PromptSecret，实际 %d 次", got)
	}

	// 4. BatchMode=true 或无交互能力：单独使用须 fail-closed 返回 ErrAuthFailed，组合链中按 ErrSignerUnavailable 跳过。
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

	// 1. PubkeyAuthentication=no：严禁触碰 Agent，回退密码认证成功。
	assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithPubkeyAuthentication(false))
	if recAgent.calls != 0 {
		t.Fatalf("PubkeyAuthentication=false 严禁调用 ListAgentKeys，实际 %d 次", recAgent.calls)
	}

	// 2. PasswordAuthentication=no 且仅配置密码认证：失败关闭。
	hopNoPw, digNoPw := mustSingleHopPlan(t, ep, mustPasswordAuth(t, passRef), baseLayer.WithPasswordAuthentication(false))
	if _, err := d.DialHop(ctx, hopNoPw, digNoPw, nil); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("PasswordAuthentication=false 须返回 ErrAuthFailed，实际 %v", err)
	}

	// 3. KbdInteractiveAuthentication=no 且仅配置 KI 认证：失败关闭。
	rule, _ := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "login", PromptPattern: "password:"})
	kiAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))
	hopNoKI, digNoKI := mustSingleHopPlan(t, ep, kiAuth, baseLayer.WithKbdInteractiveAuthentication(false))
	if _, err := d.DialHop(ctx, hopNoKI, digNoKI, nil); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("KbdInteractiveAuthentication=false 须返回 ErrAuthFailed，实际 %v", err)
	}

	// 4. PreferredAuthentications=password,publickey：即使组合链中 Agent 在前，也应优先采用 password 并成功；
	//    使用无效密码配合 publickey 时仍按优先序先尝试 password 再回退 publickey。
	prefPwOnly, _ := option.ParsePreferredAuthentications("password")
	recAgent.calls = 0
	assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithPreferredAuthentications(prefPwOnly))
	if recAgent.calls != 0 {
		t.Fatalf("PreferredAuthentications=password 不应编译 publickey Agent，实际调用 %d 次", recAgent.calls)
	}
	// PreferredAuthentications 过滤后无交集须失败关闭。
	hopMismatch, digMismatch := mustSingleHopPlan(t, ep, mustAgentAuth(t), baseLayer.WithPreferredAuthentications(prefPwOnly))
	if _, err := d.DialHop(ctx, hopMismatch, digMismatch, nil); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("PreferredAuthentications 无交集须返回 ErrAuthFailed，实际 %v", err)
	}
	// PreferredAuthentications=password,publickey 顺序校验：用仅支持 password 认证的交互回调计数确认 password 排在 publickey 之前。
	inter := &countingInteraction{canInteract: true, secretReply: "policy-pass"}
	dOrder, _ := dial.NewDialer(dial.Config{HostTrust: db, Agent: recAgent, Interaction: inter, DialContext: srv.dialFunc()})
	compLazy, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), inventory.NewAuthPasswordPrompt()))
	prefPwFirst, _ := option.ParsePreferredAuthentications("password,publickey")
	assertDialSucceeds(t, ctx, dOrder, ep, compLazy, baseLayer.WithPreferredAuthentications(prefPwFirst))
	if inter.promptCnt.Load() != 1 {
		t.Fatalf("PreferredAuthentications=password,publickey 应优先执行 password（触发 1 次 PromptSecret），实际 %d 次", inter.promptCnt.Load())
	}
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

	// 1. IdentityAgent=none：禁用 Agent，组合链安全回退至 password。
	comp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](mustAgentAuth(t), mustPasswordAuth(t, passRef)))
	assertDialSucceeds(t, ctx, d, ep, comp, baseLayer.WithIdentityAgent(option.DisabledIdentityAgent()))
	if recAgent.calls != 0 {
		t.Fatalf("IdentityAgent=none 严禁调用 Agent，实际 %d 次", recAgent.calls)
	}

	// 2. IdentityAgent=SSH_AUTH_SOCK：覆盖显式 AgentSpec 为 None。
	explicitSpec, _ := inventory.ParseAgentSpec("/tmp/old.sock")
	explicitAgent, _ := inventory.NewAuthAgent(algebraic.Some(explicitSpec))
	assertDialSucceeds(t, ctx, d, ep, explicitAgent, baseLayer.WithIdentityAgent(option.SSHAuthSockIdentityAgent()))
	if last := recAgent.seenSpecs[len(recAgent.seenSpecs)-1]; last.IsSome() {
		t.Fatalf("IdentityAgent=SSH_AUTH_SOCK 须透传 None，实际 %v", last)
	}

	// 3. IdentityAgent=$CUSTOM_AGENT：经 EnvPort 展开并透传 Some(spec)。
	iaEnv, _ := option.ParseIdentityAgent("$CUSTOM_AGENT")
	assertDialSucceeds(t, ctx, d, ep, mustAgentAuth(t), baseLayer.WithIdentityAgent(iaEnv))
	if got, ok := recAgent.seenSpecs[len(recAgent.seenSpecs)-1].Get(); !ok || got.String() != "/run/user/1000/custom.sock" {
		t.Fatalf("IdentityAgent=$CUSTOM_AGENT 透传异常: (%v, %v)", got, ok)
	}

	// 4. IdentityAgent 路径模板（~/ + %h + %p 与 ${ENV}）正确展开并透传。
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
}

func TestDial_GlobalKnownHostsHashAndVerifyHostKeyDNS(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, userDir := newRealKnownHostsDB(t)
	key, _, _, pub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{key.PublicKey()}

	// 1. global_known_hosts_file 信任命中（即使 UserKnownHostsFile=none）。
	globalDirRaw := filepath.Join(t.TempDir(), "etc-ssh")
	_ = os.MkdirAll(globalDirRaw, 0o755)
	globalFile := filepath.Join(globalDirRaw, "ssh_known_hosts")
	epGlobal := tck.MustEndpoint(t, "global-dial.example.test", 22)
	line := "global-dial.example.test " + srvPub.Algorithm() + " " + base64.StdEncoding.EncodeToString(srvPub.WireBlob()) + "\n"
	if err := os.WriteFile(globalFile, []byte(line), 0o644); err != nil {
		t.Fatalf("WriteFile(global): %v", err)
	}
	globalList, _ := option.ParseKnownHostsList([]string{globalFile})
	dBasic, _ := dial.NewDialer(dial.Config{HostTrust: db, Agent: &testSignerPort{signer: key, pub: pub}, DialContext: srv.dialFunc()})
	layerGlobal := option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithUserKnownHostsFiles(option.DisabledKnownHostsList()).
		WithGlobalKnownHostsFiles(globalList)
	assertDialSucceeds(t, ctx, dBasic, epGlobal, mustAgentAuth(t), layerGlobal)

	// 2. hash_known_hosts=true 在 accept-new 落盘时写入 |1|salt|hash，绝不落明文主机名。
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

	// 3. VerifyHostKeyDNS（no / ask / yes）配合非 policyHostTrustVerifier 信任库与 Dialer.Config.DNSResolver 兜底联动。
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
	// no：不自动信任，StrictHostKeyChecking=yes 拒绝。
	hopNo, digNo := mustSingleHopPlan(t, epDNS, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSNo))
	if _, err := dDNS.DialHop(ctx, hopNo, digNo, nil); !errors.Is(err, ports.ErrHostKeyUnknown) {
		t.Fatalf("VerifyHostKeyDNS=no 下未知主机须返回 ErrHostKeyUnknown，实际 %v", err)
	}
	// yes：DNSSEC 匹配自动信任（零交互弹窗）。
	assertDialSucceeds(t, ctx, dDNS, epDNS, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes).
		WithBatchMode(true))
	if inter.confirmCnt.Load() != 0 {
		t.Fatalf("VerifyHostKeyDNS=yes 自动信任不应弹窗，实际 %d 次", inter.confirmCnt.Load())
	}
	// ask：DNSSEC 匹配仍需人工确认。
	epDNSAsk := tck.MustEndpoint(t, "dns-ask.example.test", 22)
	sshfp.SetRecords(epDNSAsk.Host(), goodRec)
	assertDialSucceeds(t, ctx, dDNS, epDNSAsk, mustAgentAuth(t), option.UnsetOptionLayer().
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAsk).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSAsk))
	if inter.confirmCnt.Load() != 1 {
		t.Fatalf("VerifyHostKeyDNS=ask 匹配仍应触发 1 次 Confirm，实际 %d 次", inter.confirmCnt.Load())
	}
}
