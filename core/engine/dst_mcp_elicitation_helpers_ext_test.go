package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type dstPipeResponseWriter struct {
	mu      sync.Mutex
	cond    *sync.Cond
	header  http.Header
	code    int
	buf     bytes.Buffer
	eof     bool
	written bool
}

func newDSTPipeResponseWriter() *dstPipeResponseWriter {
	pw := &dstPipeResponseWriter{header: make(http.Header)}
	pw.cond = sync.NewCond(&pw.mu)
	return pw
}

func (pw *dstPipeResponseWriter) Header() http.Header { return pw.header }

func (pw *dstPipeResponseWriter) WriteHeader(statusCode int) {
	pw.mu.Lock()
	if !pw.written {
		pw.code = statusCode
		pw.written = true
	}
	pw.mu.Unlock()
}

func (pw *dstPipeResponseWriter) Write(p []byte) (int, error) {
	pw.mu.Lock()
	if !pw.written {
		pw.code = http.StatusOK
		pw.written = true
	}
	n, err := pw.buf.Write(p)
	pw.cond.Broadcast()
	pw.mu.Unlock()
	return n, err
}

func (pw *dstPipeResponseWriter) Flush() {
	pw.mu.Lock()
	pw.cond.Broadcast()
	pw.mu.Unlock()
}

func (pw *dstPipeResponseWriter) Finish() {
	pw.mu.Lock()
	pw.eof = true
	pw.cond.Broadcast()
	pw.mu.Unlock()
}

func (pw *dstPipeResponseWriter) Read(p []byte) (int, error) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	for pw.buf.Len() == 0 && !pw.eof {
		pw.cond.Wait()
	}
	if pw.buf.Len() == 0 {
		return 0, io.EOF
	}
	return pw.buf.Read(p)
}

type dstMCPEnv struct {
	clk        *sim.SimClock
	rng        *sim.SeededRand
	auditClust *sim.SimAuditCluster
	auditSink  *sim.SimAuditSink
	remoteFS   *sim.SimRemoteFS
	eng        *engine.Engine
	srv        *engine.MCPServer
	appConf    pathalg.RemotePath
	shadowPath pathalg.RemotePath
	linkPath   pathalg.RemotePath
}

func newDSTMCPEnv(seed uint64) (*dstMCPEnv, error) {
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(seed)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		return nil, err
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	remoteFS := sim.NewSimRemoteFS(clk)
	ctx := context.Background()
	for _, dir := range []string{"/work", "/etc"} {
		rp, _ := pathalg.ParseRemotePath(dir)
		if err := remoteFS.MkdirAll(ctx, rp, 0o755); err != nil {
			_ = auditSink.Close()
			return nil, err
		}
	}
	appConf, _ := pathalg.ParseRemotePath("/etc/app.conf")
	shadowPath, _ := pathalg.ParseRemotePath("/etc/shadow")
	linkPath, _ := pathalg.ParseRemotePath("/work/link")
	if err := seedDSTFile(ctx, remoteFS, appConf, "dst-orig-app"); err != nil {
		_ = auditSink.Close()
		return nil, err
	}
	if err := seedDSTFile(ctx, remoteFS, shadowPath, "dst-orig-shadow"); err != nil {
		_ = auditSink.Close()
		return nil, err
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		_ = auditSink.Close()
		return nil, err
	}
	vault := sim.NewSimVault(rng.Fork())
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}
	trRoot, _ := pathalg.ParseLocalDir("/dst-mcp/transfers")
	if err := scopedFS.EnsureRoot(trRoot, 0o700); err != nil {
		_ = auditSink.Close()
		return nil, err
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskModerate
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictAgent,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:   vault,
			Control: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
			JournalStore:   sim.NewSimJournalStore(),
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		_ = auditSink.Close()
		return nil, err
	}
	srv, err := eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(trRoot),
	})
	if err != nil {
		_ = eng.Close(ctx)
		_ = auditSink.Close()
		return nil, err
	}
	return &dstMCPEnv{
		clk: clk, rng: rng, auditClust: auditClust, auditSink: auditSink,
		remoteFS: remoteFS, eng: eng, srv: srv,
		appConf: appConf, shadowPath: shadowPath, linkPath: linkPath,
	}, nil
}

func (e *dstMCPEnv) close() error {
	ctx := context.Background()
	var firstErr error
	if e.srv != nil {
		firstErr = errors.Join(firstErr, e.srv.Close(ctx))
	}
	if e.eng != nil {
		firstErr = errors.Join(firstErr, e.eng.Close(ctx))
	}
	if e.auditSink != nil {
		firstErr = errors.Join(firstErr, e.auditSink.Close())
	}
	return firstErr
}

func seedDSTFile(ctx context.Context, rfs *sim.SimRemoteFS, p pathalg.RemotePath, content string) error {
	spec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644})
	if err != nil {
		return err
	}
	_, err = rfs.WriteFileAtomic(ctx, p, spec, strings.NewReader(content))
	return err
}

func readDSTFile(ctx context.Context, rfs *sim.SimRemoteFS, p pathalg.RemotePath) (string, bool, error) {
	if _, err := rfs.Stat(ctx, p); err != nil {
		return "", false, nil
	}
	limits, err := ports.NewReadLimits(1 << 20)
	if err != nil {
		return "", false, err
	}
	var out []byte
	err = rfs.WithReadFile(ctx, p, limits, func(r io.Reader, _ int64) error {
		var rErr error
		out, rErr = io.ReadAll(r)
		return rErr
	})
	return string(out), err == nil, err
}

func dstMarshalFileWrite(id int64, path, content string) ([]byte, error) {
	return protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": protocol.MethodToolsCall,
		"params": map[string]any{
			"name": protocol.ToolNameFile,
			"arguments": map[string]any{
				"action": "write", "target": "ops@10.20.0.1:22", "path": path, "content": content,
			},
		},
	})
}

func dstMarshalReadOnlyNodes(id int64) ([]byte, error) {
	return protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": protocol.MethodToolsCall,
		"params": map[string]any{
			"name":      protocol.ToolNameNodes,
			"arguments": map[string]any{"action": "list_nodes"},
		},
	})
}

func dstDecodeCallOutcome(f engineSSEFrame) (ok bool, code string, err error) {
	if f.Error != nil {
		return false, fmt.Sprintf("rpc:%d", f.Error.Code), nil
	}
	var res protocol.CallToolResult
	if uErr := jsonv2.Unmarshal(f.Result, &res); uErr != nil {
		return false, "", uErr
	}
	if !res.IsError {
		return true, "ok", nil
	}
	var body map[string]any
	if len(res.StructuredContent) > 0 {
		if uErr := jsonv2.Unmarshal(res.StructuredContent, &body); uErr != nil {
			return false, "", uErr
		}
	}
	c, _ := body["code"].(string)
	return false, c, nil
}

func dstReadNextSSEFrame(br *bufio.Reader) (engineSSEFrame, bool, error) {
	for {
		line, err := br.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return engineSSEFrame{}, false, nil
		}
		if err != nil {
			return engineSSEFrame{}, false, err
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data: ") {
			var f engineSSEFrame
			if uErr := jsonv2.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &f); uErr != nil {
				return engineSSEFrame{}, false, uErr
			}
			return f, true, nil
		}
	}
}

func dstPostHTTPSync(h http.Handler, sid string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func dstBuildMaliciousReply(variant byte, id jsontext.Value) (reply map[string]any, wantCode string) {
	switch variant % 6 {
	case 0:
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{"confirm": false}}}, "approval_rejected"
	case 1:
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{}}}, "authorization_denied"
	case 2:
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{"confirm": "true"}}}, "authorization_denied"
	case 3:
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "extra": 1}}}, "authorization_denied"
	case 4:
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result":  map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": strings.Repeat("x", 257)}},
		}, "authorization_denied"
	default:
		return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": "dst ui fault"}}, "approval_rejected"
	}
}

func verifyDSTAuditAndFSInvariants(env *dstMCPEnv, approved map[string]string, denied []string, hadSiblingHalt bool) ([sha256.Size]byte, error) {
	ctx := context.Background()
	if err := verifyDSTRemoteFS(ctx, env, approved, denied); err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := verifyDSTAuditPairs(env.auditClust.Entries(), hadSiblingHalt); err != nil {
		return [sha256.Size]byte{}, err
	}
	return env.auditClust.Digest()
}

func verifyDSTRemoteFS(ctx context.Context, env *dstMCPEnv, approved map[string]string, denied []string) error {
	for path, want := range approved {
		rp, _ := pathalg.ParseRemotePath(path)
		got, ok, err := readDSTFile(ctx, env.remoteFS, rp)
		if err != nil || !ok || got != want {
			return fmt.Errorf("已批准路径 %s 期望内容 %q，实际 ok=%v got=%q err=%w", path, want, ok, got, err)
		}
	}
	for _, path := range denied {
		rp, _ := pathalg.ParseRemotePath(path)
		if _, ok, _ := readDSTFile(ctx, env.remoteFS, rp); ok {
			return fmt.Errorf("未获批准路径 %s 严禁存在远端写入副作用", path)
		}
	}
	if got, ok, _ := readDSTFile(ctx, env.remoteFS, env.appConf); !ok || got != "dst-orig-app" {
		return fmt.Errorf("/etc/app.conf 遭篡改: ok=%v got=%q", ok, got)
	}
	if got, ok, _ := readDSTFile(ctx, env.remoteFS, env.shadowPath); !ok || got != "dst-orig-shadow" {
		return fmt.Errorf("/etc/shadow 遭篡改: ok=%v got=%q", ok, got)
	}
	return nil
}

func verifyDSTAuditPairs(entries []ports.AuditEntry, hadSiblingHalt bool) error {
	authCount := make(map[string]int)
	finCount := make(map[string]int)
	deniedSet := make(map[string]bool)
	for _, e := range entries {
		id := e.OperationID().String()
		switch e.Phase() {
		case ports.AuditPhaseAuthorized:
			authCount[id]++
		case ports.AuditPhaseFinalized:
			finCount[id]++
		case ports.AuditPhaseDenied:
			deniedSet[id] = true
		}
	}
	for id, fc := range finCount {
		ac, exists := authCount[id]
		if !exists || fc > ac {
			return fmt.Errorf("操作 %s 存在多余或无前驱 Authorized 的 Finalized 审计: auth=%d fin=%d", id, ac, fc)
		}
	}
	unclosed := 0
	for id, ac := range authCount {
		if deniedSet[id] {
			return fmt.Errorf("操作 %s 同时存在 Authorized 与 Denied 审计记录", id)
		}
		fc := finCount[id]
		if fc > ac {
			return fmt.Errorf("操作 %s Finalized 计数超过 Authorized: auth=%d fin=%d", id, ac, fc)
		}
		unclosed += ac - fc
	}
	maxAllowedOrphans := 0
	if hadSiblingHalt {
		maxAllowedOrphans = 1
	}
	if unclosed > maxAllowedOrphans {
		return fmt.Errorf("检测到孤儿审计记录: unclosed=%d maxAllowed=%d totalEntries=%d", unclosed, maxAllowedOrphans, len(entries))
	}
	return nil
}

func dstWaitTimers(clk *sim.SimClock, n int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return clk.WaitPending(ctx, n)
}
