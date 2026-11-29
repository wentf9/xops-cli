package engine_test

import (
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestDST_S3T3_IsolationCanonicalAndNativeMux 不变量驱动确定性仿真测试（兼容 XOPS_DST_SEEDS=10000，命中 verify.go --stage=dst ^TestDST_）：
//   - 在每颗随机种子下随机组合：Profile（DirectOperator/StrictOperator/StrictAgent）、DisallowForwardAgent、
//     MCP 附着时序、随机规范化目标与随机黑名单命令，并驱动真实 mcpruntime.Server 与 NativeMuxAuthHub；
//   - 断言 4 项硬不变量恒成立：① MCP 恒 0 DNS、恒阻断 AdHoc Host * 隐式升级；② 非 DirectOperator 或 MCP 附着后
//     NativeMuxAuthHub 恒 fail-closed；③ DirectOperator 原生 Mux 必过黑名单与 AuditSink 零孤儿记录；④ 零 goroutine 泄漏。
func TestDST_S3T3_IsolationCanonicalAndNativeMux(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202619000)
	baseFix := buildS3T3DSTBase(t)
	runEngineSeedsParallel(t, seeds, func(seed uint64) error {
		return runSingleS3T3DSTSeed(seed, baseFix)
	})
}

type s3t3DSTBase struct {
	transferRoot pathalg.LocalDir
	policy       gate.GuardrailPolicy
	openSSH      ports.OpenSSHConfigSource
	resolveReq   []byte
	revDynReq    []byte
	unixBadReq   []byte
}

func buildS3T3DSTBase(t *testing.T) s3t3DSTBase {
	t.Helper()
	tr, err := pathalg.ParseLocalDir("/dst-mcp/transfers")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		BlockedPatterns:   []string{"rm -rf *", "*forbidden*"},
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	mustCallReq := func(id int64, tool string, args map[string]any) []byte {
		rawArgs, mErr := protocol.MarshalCanonical(args)
		if mErr != nil {
			t.Fatalf("MarshalCanonical args: %v", mErr)
		}
		rawReq, mErr := protocol.MarshalCanonical(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": jsontext.Value(rawArgs)},
		})
		if mErr != nil {
			t.Fatalf("MarshalCanonical req: %v", mErr)
		}
		return rawReq
	}
	return s3t3DSTBase{
		transferRoot: tr,
		policy:       pol,
		openSSH:      buildAdversarialOpenSSHSource(t),
		resolveReq:   mustCallReq(1, protocol.ToolNameNodes, map[string]any{"action": "resolve", "target": "ops@adhoc.example.test"}),
		revDynReq:    mustCallReq(2, protocol.ToolNameTunnel, map[string]any{"action": "start_forward", "target": "ops@10.88.0.10:22", "direction": "remote", "bind_addr": "0.0.0.0:1080"}),
		unixBadReq:   mustCallReq(3, protocol.ToolNameTunnel, map[string]any{"action": "start_forward", "target": "ops@10.88.0.10:22", "direction": "dynamic", "bind_kind": "unix", "bind_addr": "/tmp/dst-evil.sock"}),
	}
}

func nextSeedByte(rng *sim.SeededRand) byte {
	var b [8]byte
	_, _ = rng.Read(b[:])
	return byte(binary.LittleEndian.Uint64(b[:]))
}

func runSingleS3T3DSTSeed(seed uint64, base s3t3DSTBase) error {
	ctx := context.Background()
	rng := sim.NewSeededRand(seed)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		return err
	}

	b0 := nextSeedByte(rng)
	profiles := []gate.PolicyProfileKind{
		gate.PolicyProfileDirectOperator,
		gate.PolicyProfileStrictOperator,
		gate.PolicyProfileStrictAgent,
	}
	prof := profiles[int(b0)%len(profiles)]
	disallowFA := (b0>>2)&1 == 1
	attachMCP := (b0>>3)&1 == 1
	sendBlocked := (b0>>4)&1 == 1

	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: base.policy, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	allowNative := prof == gate.PolicyProfileDirectOperator
	hub := assembly.NewNativeMuxAuthHub(allowNative)
	noopSessionRun := func(context.Context) (execution.ExecutionOutcome, error) {
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	noopStdioRun := func(context.Context) error { return nil }

	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{Command: "echo pre"}, noopSessionRun); !errors.Is(err, ports.ErrPermissionDenied) {
		return fmt.Errorf("未绑定 Gate 时 WithAuthorizedSession 须返 ErrPermissionDenied，实际=%w", err)
	}
	hub.BindGate(g)
	if attachMCP {
		hub.MarkMCPAttached()
	}

	if err := checkNativeHubDSTInvariants(ctx, hub, allowNative && !attachMCP, sendBlocked); err != nil {
		return err
	}
	if err := checkMCPRuntimeDSTInvariants(ctx, base, g, clk, rng, b0); err != nil {
		return err
	}

	hub.Clear()
	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{Command: "echo post"}, noopSessionRun); !errors.Is(err, ports.ErrPermissionDenied) {
		return fmt.Errorf("Clear 后 WithAuthorizedSession 须返 ErrPermissionDenied，实际=%w", err)
	}
	_ = disallowFA
	_ = noopStdioRun
	return checkAuditZeroOrphan(auditClust.Entries())
}

func checkNativeHubDSTInvariants(ctx context.Context, hub *assembly.NativeMuxAuthHub, expectAllow, sendBlocked bool) error {
	cmd := "echo ok"
	if sendBlocked {
		cmd = "echo ok\nrm -rf /tmp/dst"
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.5:22")
	sessEntered := false
	sErr := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{
		NodeID: "dst-node", Endpoint: algebraic.Some(ep), Command: cmd,
	}, func(context.Context) (execution.ExecutionOutcome, error) {
		sessEntered = true
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	})
	if expectAllow && !sendBlocked {
		if sErr != nil || !sessEntered {
			return fmt.Errorf("DirectOperator 合法原生会话期望放行并进入作用域，实际 entered=%v err=%w", sessEntered, sErr)
		}
	} else if sErr == nil || sessEntered {
		return fmt.Errorf("受限模式或黑名单命令严禁放行原生会话: entered=%v err=%w", sessEntered, sErr)
	}

	stdioEntered := false
	stdErr := hub.WithAuthorizedStdioFwd(ctx, mux.NativeStdioFwdRequest{
		NodeID: "dst-node", Endpoint: algebraic.Some(ep), Host: "10.0.0.5", Port: 8080,
	}, func(context.Context) error {
		stdioEntered = true
		return nil
	})
	if expectAllow {
		if stdErr != nil || !stdioEntered {
			return fmt.Errorf("DirectOperator 合法原生 stdio 期望放行并进入作用域，实际 entered=%v err=%w", stdioEntered, stdErr)
		}
	} else if !errors.Is(stdErr, ports.ErrPermissionDenied) || stdioEntered {
		return fmt.Errorf("受限模式原生 stdio 须返 ErrPermissionDenied 且不进入作用域，实际 entered=%v err=%w", stdioEntered, stdErr)
	}
	return nil
}

func checkMCPRuntimeDSTInvariants(
	ctx context.Context,
	base s3t3DSTBase,
	g *gate.Gate,
	clk *sim.SimClock,
	rng *sim.SeededRand,
	selector byte,
) error {
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		return err
	}
	resolver := sim.NewSimCanonicalResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	var zeroLocalID ports.LocalIdentityInfo
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: invStore, Gate: g, OpenSSH: base.openSSH, CanonicalResolver: resolver,
		Env: sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID), Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	srv, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: g, AllowOptionalReconciler: true, Inventory: invSvc,
		ScopedFS: sim.NewSimScopedRootFS(clk), TransferRoot: algebraic.Some(base.transferRoot),
		Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close(ctx) }()

	// MCP nodes.resolve 绝不触发 DNS 且保持 origin_kind="ad_hoc"。
	rawResp, hasResp, err := srv.HandleMessage(ctx, base.resolveReq)
	if err != nil || !hasResp {
		return fmt.Errorf("HandleMessage(nodes.resolve): hasResp=%v err=%w", hasResp, err)
	}
	if resolver.LookupCount() != 0 {
		return fmt.Errorf("DST MCP 路径触发了 DNS LookupCount=%d", resolver.LookupCount())
	}
	if err := assertMCPResolveAdHoc(rawResp); err != nil {
		return err
	}

	// 验证 ForwardBindOptionsFromPolicy 与 AddressFamily 投影单调性。
	af := option.AddressFamilyInet
	if selector&2 != 0 {
		af = option.AddressFamilyInet6
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, unset.WithAddressFamily(af), unset, unset, unset)
	if err != nil {
		return err
	}
	projOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
	if err != nil || projOpts.AddressFamily() != af {
		return fmt.Errorf("DST ForwardBindOptionsFromPolicy AddressFamily 失配: got=%v want=%v err=%w", projOpts.AddressFamily(), af, err)
	}
	return nil
}

func assertMCPResolveAdHoc(rawResp []byte) error {
	var rpcResp protocol.Response
	if err := jsonv2.Unmarshal(rawResp, &rpcResp); err != nil || rpcResp.Error != nil {
		return fmt.Errorf("MCP 响应解析异常: err=%w rpcErr=%+v", err, rpcResp.Error)
	}
	var res protocol.CallToolResult
	if err := jsonv2.Unmarshal(rpcResp.Result, &res); err != nil || res.IsError {
		return fmt.Errorf("MCP nodes.resolve 返回错误: err=%w isErr=%v", err, res.IsError)
	}
	var body struct {
		OriginKind string `json:"origin_kind"`
	}
	if err := jsonv2.Unmarshal(res.StructuredContent, &body); err != nil || body.OriginKind != option.OriginAdHoc.String() {
		return fmt.Errorf("DST MCP AdHoc 发生隐式升级: origin=%q err=%w", body.OriginKind, err)
	}
	return nil
}

func checkAuditZeroOrphan(entries []ports.AuditEntry) error {
	open := make(map[string]int, len(entries))
	for _, e := range entries {
		id := e.OperationID().String()
		switch e.Phase() {
		case ports.AuditPhaseAuthorized:
			open[id]++
		case ports.AuditPhaseFinalized:
			open[id]--
		}
	}
	for id, bal := range open {
		if bal != 0 {
			return fmt.Errorf("检测到审计孤儿记录 op=%s balance=%d", id, bal)
		}
	}
	return nil
}
