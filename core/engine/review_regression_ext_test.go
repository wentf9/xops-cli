package engine_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type faultInjectScopedFS struct {
	*sim.SimScopedRootFS
	mu           sync.Mutex
	failReadPath string
}

func (f *faultInjectScopedFS) setFailReadPath(p string) {
	f.mu.Lock()
	f.failReadPath = p
	f.mu.Unlock()
}

//xops:syncclosure
//xops:borrowed
func (f *faultInjectScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	f.mu.Lock()
	target := f.failReadPath
	f.mu.Unlock()
	if target != "" {
		dest, pErr := pathalg.ParseLocalRootedDest(target)
		if pErr == nil {
			exists := false
			_ = f.SimScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error {
				if _, sErr := root.Stat(dest); sErr == nil {
					exists = true
				}
				return nil
			})
			if exists {
				return ports.ErrNotFound
			}
		}
	}
	return f.SimScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

func newApprovalHTTPRig(t *testing.T, httpChunk int64) (*fullSimRig, *engine.MCPServer, *faultInjectScopedFS) {
	return newApprovalHTTPRigWithThreshold(t, httpChunk, security.RiskModerate)
}

func newApprovalHTTPRigWithThreshold(t *testing.T, httpChunk int64, thresh security.RiskLevel) (*fullSimRig, *engine.MCPServer, *faultInjectScopedFS) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261128)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	baseFS := sim.NewSimScopedRootFS(clk)
	faultFS := &faultInjectScopedFS{SimScopedRootFS: baseFS}
	remoteFS := sim.NewSimRemoteFS(clk)
	for _, dir := range []string{"/tmp", "/srv", "/stream"} {
		rp, _ := pathalg.ParseRemotePath(dir)
		if err := remoteFS.MkdirAll(context.Background(), rp, 0o755); err != nil {
			t.Fatalf("remoteFS.MkdirAll(%s): %v", dir, err)
		}
	}
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	journalStore := sim.NewSimJournalStore()
	vault := sim.NewUninitializedSimVault(rng.Fork())
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}

	transferRoot, _ := pathalg.ParseLocalDir("/mcp-approval/transfers")
	artifactRoot, _ := pathalg.ParseLocalDir("/mcp-approval/artifacts")
	if err := baseFS.EnsureRoot(transferRoot, 0o700); err != nil {
		t.Fatalf("EnsureRoot transfer: %v", err)
	}
	if err := baseFS.EnsureRoot(artifactRoot, 0o700); err != nil {
		t.Fatalf("EnsureRoot artifact: %v", err)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = thresh
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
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
			ScopedFS: faultFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:   vault,
			Control: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
			JournalStore:   journalStore,
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: sim.NewSimPrivilegeEscalator(),
			ShellProbe:          sim.NewSimShellProbe(zeroProbe),
			Forwarder:           sim.NewSimForwarder(),
			TUNDevice:           sim.NewSimTUNDevicePort(),
			MuxSocket:           sim.NewSimMuxSocket(innerDialer),
			Dialer:              dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	mcpSrv, err := eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(transferRoot), ArtifactRoot: algebraic.Some(artifactRoot), HTTPChunkSize: httpChunk,
	})
	if err != nil {
		_ = eng.Close(context.Background())
		t.Fatalf("NewMCPServer: %v", err)
	}
	rig := &fullSimRig{
		clk: clk, rng: rng, auditClust: auditClust, auditSink: auditSink,
		scopedFS: baseFS, remoteFS: remoteFS, invStore: invStore, journalStore: journalStore,
		vault: vault, dialer: dialer, transferRoot: transferRoot, artifactRoot: artifactRoot, eng: eng,
	}
	return rig, mcpSrv, faultFS
}

func TestEngineMCP_HTTPStreamTwoStepApprovalWraparoundAndReadFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	const chunkSize = 4096
	rig, srv, faultFS := newApprovalHTTPRigWithThreshold(t, chunkSize, security.RiskDangerous)
	defer rig.close(t)

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error { return srv.ServeHTTPListener(srvCtx, ln) }); err != nil {
			return err
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = srv.Close(context.Background()) }()
			sid := initHTTPMCPSession(t, client, baseURL)
			payload := makeDeterministicBytes(10 * 1024)
			wantDigest := security.DigestBytes(payload)

			assertSingleApprovalMultiChunkHTTPUpload(t, client, baseURL, sid, payload, wantDigest)
			assertHTTPStreamLegacyApprovalHeaderRejected(t, client, baseURL, sid)
			assertHTTPUploadOffsetWraparoundRejected(t, client, baseURL, sid)
			assertSingleApprovalHTTPDownload(t, client, baseURL, sid, payload, wantDigest)
			assertHTTPDownloadPreHeaderReadFailClosed(t, client, baseURL, sid, faultFS, len(payload))
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("HTTP stream flow: %v", runErr)
	}
	assertRiskSafeHTTPStreamFailClosed428(t, chunkSize)
}

func assertRiskSafeHTTPStreamFailClosed428(t *testing.T, chunkSize int) {
	t.Helper()
	rig, srv, _ := newApprovalHTTPRigWithThreshold(t, int64(chunkSize), security.RiskSafe)
	defer rig.close(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(RiskSafe): %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error { return srv.ServeHTTPListener(srvCtx, ln) }); err != nil {
			return err
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = srv.Close(context.Background()) }()
			sid := initHTTPMCPSession(t, client, baseURL)
			rep := callHTTPMCPToolRaw(t, client, baseURL, sid, 10, protocol.ToolNameTransfer, map[string]any{
				"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
				"remote_path": "/stream/risksafe.bin", "total_bytes": 16,
			})
			if !rep.isErr || rep.body["code"] != "elicitation_unsupported" || rep.body["approval_challenge"] != nil {
				t.Fatalf("RiskSafe transfer start 期望 elicitation_unsupported 且零 challenge，实际=%+v", rep)
			}
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("HTTP RiskSafe fail-closed flow: %v", runErr)
	}
}

func makeDeterministicBytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*29 + 11) % 251)
	}
	return out
}

func initHTTPMCPSession(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	req, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"approval-test","version":"1.0"}}}`),
	)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("initialize failed: status=%d sid=%q", resp.StatusCode, sid)
	}
	return sid
}

type httpMCPToolReply struct {
	body  map[string]any
	isErr bool
}

func postHTTPMCPToolExpectOK(t *testing.T, client *http.Client, baseURL, sid string, id int64, tool string, args map[string]any) map[string]any {
	t.Helper()
	rep := callHTTPMCPToolRaw(t, client, baseURL, sid, id, tool, args)
	if rep.isErr {
		t.Fatalf("工具 %s 预期成功，实际=%+v", tool, rep.body)
	}
	return rep.body
}

func callHTTPMCPToolRaw(t *testing.T, client *http.Client, baseURL, sid string, id int64, tool string, args map[string]any) httpMCPToolReply {
	t.Helper()
	rawArgs, _ := protocol.MarshalCanonical(args)
	rawReq, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": jsontext.Value(rawArgs)},
	})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(rawReq))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp status=%d body=%s", resp.StatusCode, raw)
	}
	var rpcResp protocol.Response
	if err := jsonv2.Unmarshal(raw, &rpcResp); err != nil || rpcResp.Error != nil {
		t.Fatalf("rpcResp err=%v rpcErr=%+v", err, rpcResp.Error)
	}
	var res protocol.CallToolResult
	if err := jsonv2.Unmarshal(rpcResp.Result, &res); err != nil {
		t.Fatalf("CallToolResult: %v", err)
	}
	var out map[string]any
	if len(res.StructuredContent) > 0 {
		_ = jsonv2.Unmarshal(res.StructuredContent, &out)
	}
	return httpMCPToolReply{body: out, isErr: res.IsError}
}

func doStreamHTTP(t *testing.T, client *http.Client, method, url, sid string, offset uint64, hasOffset bool, approvalHdr string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	if hasOffset {
		req.Header.Set("X-Xops-Start-Offset", strconv.FormatUint(offset, 10))
	}
	if approvalHdr != "" {
		req.Header.Set("X-Xops-Approval", approvalHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header, raw
}

func assertSingleApprovalMultiChunkHTTPUpload(t *testing.T, client *http.Client, baseURL, sid string, payload []byte, wantDigest security.Digest) {
	t.Helper()
	startRes := postHTTPMCPToolExpectOK(t, client, baseURL, sid, 10, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/stream/approved.bin", "total_bytes": len(payload), "expected_digest": wantDigest.String(),
	})
	tid, _ := startRes["transfer_id"].(string)
	streamURL := baseURL + "/transfers/" + tid + "/stream?commit=true"

	st, _, raw := doStreamHTTP(t, client, http.MethodPut, streamURL, sid, 0, true, "", payload)
	if st != http.StatusOK {
		t.Fatalf("多分片上传+commit 期望 200，实际=%d body=%s", st, raw)
	}
	var doneRes map[string]any
	if err := jsonv2.Unmarshal(raw, &doneRes); err != nil || doneRes["committed"] != true || doneRes["actual_digest"] != wantDigest.String() {
		t.Fatalf("最终上传 commit 响应失配: res=%+v err=%v", doneRes, err)
	}
}

func assertHTTPStreamLegacyApprovalHeaderRejected(t *testing.T, client *http.Client, baseURL, sid string) {
	t.Helper()
	startRes := postHTTPMCPToolExpectOK(t, client, baseURL, sid, 15, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/stream/legacy-hdr.bin", "total_bytes": 16,
	})
	tid, _ := startRes["transfer_id"].(string)
	st, _, raw := doStreamHTTP(t, client, http.MethodPut, baseURL+"/transfers/"+tid+"/stream", sid, 0, true, `{"verdict":"allow"}`, []byte("12345678"))
	if st != http.StatusBadRequest || !strings.Contains(string(raw), `"invalid_header"`) {
		t.Fatalf("废弃 X-Xops-Approval 请求头期望 400 invalid_header，实际=%d body=%s", st, raw)
	}
}

func assertHTTPUploadOffsetWraparoundRejected(t *testing.T, client *http.Client, baseURL, sid string) {
	t.Helper()
	startRes := postHTTPMCPToolExpectOK(t, client, baseURL, sid, 20, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload",
		"remote_path": "/stream/wrap.bin", "total_bytes": 16,
	})
	tid, _ := startRes["transfer_id"].(string)
	st, _, raw := doStreamHTTP(t, client, http.MethodPut, baseURL+"/transfers/"+tid+"/stream", sid, math.MaxUint64, true, "", []byte("12345678"))
	if st != http.StatusRequestEntityTooLarge {
		t.Fatalf("恶意 MaxUint64 偏移必须返回 413，实际=%d body=%s", st, raw)
	}
}

func assertSingleApprovalHTTPDownload(t *testing.T, client *http.Client, baseURL, sid string, wantPayload []byte, wantDigest security.Digest) {
	t.Helper()
	startRes := postHTTPMCPToolExpectOK(t, client, baseURL, sid, 30, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
		"remote_path": "/stream/approved.bin", "local_dest": "http-dl/approved.bin", "total_bytes": len(wantPayload),
	})
	tid, _ := startRes["transfer_id"].(string)
	streamURL := baseURL + "/transfers/" + tid + "/stream"

	st, hdr, got := doStreamHTTP(t, client, http.MethodGet, streamURL, sid, 0, false, "", nil)
	if st != http.StatusOK || !bytes.Equal(got, wantPayload) || hdr.Get("X-Xops-Transfer-Digest") != wantDigest.String() {
		t.Fatalf("单次 GET 下载失配: status=%d len=%d digest=%q", st, len(got), hdr.Get("X-Xops-Transfer-Digest"))
	}
}

func assertHTTPDownloadPreHeaderReadFailClosed(t *testing.T, client *http.Client, baseURL, sid string, faultFS *faultInjectScopedFS, size int) {
	t.Helper()
	startRes := postHTTPMCPToolExpectOK(t, client, baseURL, sid, 40, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": "ops@10.20.0.1:22", "direction": "download",
		"remote_path": "/stream/approved.bin", "local_dest": "http-dl/fail-read.bin", "total_bytes": size,
	})
	tid, _ := startRes["transfer_id"].(string)
	streamURL := baseURL + "/transfers/" + tid + "/stream"
	faultFS.setFailReadPath("http-dl/fail-read.bin")
	defer faultFS.setFailReadPath("")
	st, _, raw := doStreamHTTP(t, client, http.MethodGet, streamURL, sid, 0, false, "", nil)
	if st == http.StatusOK || !strings.Contains(string(raw), `"code"`) {
		t.Fatalf("ScopedRootFS 写头前读失败绝不可返回 200 OK 空体: status=%d body=%s", st, raw)
	}
}

func TestEngineMCP_TransferRecoverAllGatedAndInspectByHandleToken(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)
	if _, err := srv.Prepare(context.Background()); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	t.Run("recover_all_read_only_writes_finalized_audit", func(t *testing.T) {
		assertMCPTransferRecoverAllAudit(t, rig, srv)
	})
	t.Run("recover_all_prune_fails_closed_and_rejects_legacy_approval", func(t *testing.T) {
		assertMCPTransferRecoverAllPruneRejected(t, srv)
	})
	t.Run("inspect_by_handle_token_without_transfer_id", func(t *testing.T) {
		assertMCPTransferInspectByHandleToken(t)
	})
}

type faultListJournalStore struct {
	*sim.SimJournalStore
	mu      sync.Mutex
	listErr error
}

func (s *faultListJournalStore) setListErr(err error) {
	s.mu.Lock()
	s.listErr = err
	s.mu.Unlock()
}

func (s *faultListJournalStore) ListActive(ctx context.Context) ([]security.OperationID, error) {
	s.mu.Lock()
	err := s.listErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.SimJournalStore.ListActive(ctx)
}

func newRecoverAllAuditMCPRig(t *testing.T) (*fullSimRig, *engine.MCPServer, *faultListJournalStore) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261217)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	baseFS := sim.NewSimScopedRootFS(clk)
	baseJS := sim.NewSimJournalStore()
	faultJS := &faultListJournalStore{SimJournalStore: baseJS}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskModerate
	var zeroID ports.LocalIdentityInfo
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
			ScopedFS: baseFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
		},
		Storage: engine.StorageConfig{JournalStore: faultJS},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    sim.NewSimDialer(clk, rng.Fork()),
		},
	})
	if err != nil {
		_ = auditSink.Close()
		t.Fatalf("engine.New: %v", err)
	}
	srv, err := eng.NewMCPServer(engine.MCPConfig{})
	if err != nil {
		_ = eng.Close(context.Background())
		_ = auditSink.Close()
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := srv.Prepare(context.Background()); err != nil {
		_ = eng.Close(context.Background())
		_ = auditSink.Close()
		t.Fatalf("Prepare: %v", err)
	}
	rig := &fullSimRig{auditClust: auditClust, auditSink: auditSink, journalStore: baseJS, eng: eng}
	return rig, srv, faultJS
}

func seedEngineStartedJournal(t *testing.T, js *sim.SimJournalStore, id security.OperationID, dest fsm.TransferDest) {
	t.Helper()
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{
		TransferID: id, Dest: dest, TotalBytes: 4, JournalVersion: fsm.JournalVersionV2, Generation: 1,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	initSt, err := fsm.NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState: %v", err)
	}
	_, effs, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	if err != nil {
		t.Fatalf("TransitionTransfer(start): %v", err)
	}
	appendJournalEffects(t, context.Background(), js, effs)
}

func assertSingleRecoverAllFinalizedAudit(
	t *testing.T,
	auditClust *sim.SimAuditCluster,
	startIdx int,
	wantOutcome ports.AuditOutcome,
	wantCode string,
) {
	t.Helper()
	var matched []ports.AuditEntry
	for _, e := range auditClust.Entries()[startIdx:] {
		if e.Binding().Tool() == protocol.ToolNameTransfer && e.Binding().Action() == "recover_all" && e.Phase() == ports.AuditPhaseFinalized {
			matched = append(matched, e)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("recover_all Finalized audit count = %d, want 1", len(matched))
	}
	got := matched[0]
	if got.Outcome() != wantOutcome || got.ErrorCode() != wantCode {
		t.Fatalf("recover_all Finalized audit = (outcome=%v, code=%q), want (outcome=%v, code=%q)", got.Outcome(), got.ErrorCode(), wantOutcome, wantCode)
	}
	if got.Risk() != security.RiskSafe || got.Binding().Parameters()["prune_superseded"] != "false" {
		t.Fatalf("recover_all audit metadata = (risk=%v, params=%v), want (safe, prune_superseded=false)", got.Risk(), got.Binding().Parameters())
	}
}

func mustSingleRecoverAllEntry(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	entries, ok := body["entries"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("recover_all entries = %#v, want len 1", body["entries"])
	}
	entry, ok := entries[0].(map[string]any)
	if !ok {
		t.Fatalf("recover_all entry[0] = %#v, want object", entries[0])
	}
	return entry
}

func TestEngineMCP_TransferRecoverAllAuditOutcomeUnknown(t *testing.T) {
	defer goleak.VerifyNone(t)
	upPath, err := pathalg.ParseRemotePath("/srv/recover-audit.bin")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	upDest, err := fsm.NewUploadDest(upPath)
	if err != nil {
		t.Fatalf("NewUploadDest: %v", err)
	}

	t.Run("healthy_empty_and_active", func(t *testing.T) {
		rig, srv, js := newRecoverAllAuditMCPRig(t)
		defer rig.close(t)
		before := len(rig.auditClust.Entries())
		res, _ := callEngineMCPTool(t, srv, 10, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
		if res.IsError {
			t.Fatalf("recover all (empty) unexpected error: %s", res.StructuredContent)
		}
		assertSingleRecoverAllFinalizedAudit(t, rig.auditClust, before, ports.AuditOutcomeSucceeded, "")

		id, _ := security.ParseOperationID("op-mcp-rec-healthy-1")
		seedEngineStartedJournal(t, js.SimJournalStore, id, upDest)
		before = len(rig.auditClust.Entries())
		res, body := callEngineMCPTool(t, srv, 11, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
		if res.IsError {
			t.Fatalf("recover all (active) unexpected error: %s", res.StructuredContent)
		}
		if entry := mustSingleRecoverAllEntry(t, body); entry["error"] != nil {
			t.Fatalf("healthy entry unexpected error: %+v", entry)
		}
		assertSingleRecoverAllFinalizedAudit(t, rig.auditClust, before, ports.AuditOutcomeSucceeded, "")
	})

	t.Run("corrupt_journal_entry", func(t *testing.T) {
		rig, srv, js := newRecoverAllAuditMCPRig(t)
		defer rig.close(t)
		id, _ := security.ParseOperationID("op-mcp-rec-corrupt-1")
		seedEngineStartedJournal(t, js.SimJournalStore, id, upDest)
		js.CorruptGeneration(id, 1, errors.New("corrupt tail"))
		before := len(rig.auditClust.Entries())
		res, body := callEngineMCPTool(t, srv, 12, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
		if res.IsError {
			t.Fatalf("recover all (corrupt entry) should return per-entry error with rErr==nil, got: %s", res.StructuredContent)
		}
		if entry := mustSingleRecoverAllEntry(t, body); entry["error"] == nil || entry["error"] == "" {
			t.Fatalf("corrupt entry missing error field: %+v", entry)
		}
		assertSingleRecoverAllFinalizedAudit(t, rig.auditClust, before, ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
	})

	t.Run("uncertain_commit_entry", func(t *testing.T) {
		rig, srv, js := newRecoverAllAuditMCPRig(t)
		defer rig.close(t)
		id, _ := security.ParseOperationID("op-mcp-rec-uncertain-1")
		seedEngineCommitStarted(t, js.SimJournalStore, id, upDest)
		before := len(rig.auditClust.Entries())
		res, body := callEngineMCPTool(t, srv, 13, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
		if res.IsError {
			t.Fatalf("recover all (uncertain entry) should return per-entry error with rErr==nil, got: %s", res.StructuredContent)
		}
		entry := mustSingleRecoverAllEntry(t, body)
		if entry["uncertain_commit"] != true || entry["error"] == nil || entry["error"] == "" {
			t.Fatalf("uncertain entry missing uncertain_commit/error: %+v", entry)
		}
		assertSingleRecoverAllFinalizedAudit(t, rig.auditClust, before, ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
	})

	t.Run("list_active_corrupt_data", func(t *testing.T) {
		rig, srv, js := newRecoverAllAuditMCPRig(t)
		defer rig.close(t)
		js.setListErr(ports.ErrCorruptData)
		before := len(rig.auditClust.Entries())
		res, _ := callEngineMCPTool(t, srv, 14, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
		if !res.IsError {
			t.Fatalf("recover all (ListActive ErrCorruptData) expected tool error, got: %s", res.StructuredContent)
		}
		assertSingleRecoverAllFinalizedAudit(t, rig.auditClust, before, ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
	})
}

func assertMCPTransferRecoverAllAudit(t *testing.T, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	res1, _ := callEngineMCPTool(t, srv, 1, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true})
	if res1.IsError {
		t.Fatalf("recover all(read-only) 失败: %s", res1.StructuredContent)
	}
	for _, e := range rig.auditClust.Entries() {
		if e.Binding().Tool() == protocol.ToolNameTransfer && e.Binding().Action() == "recover_all" && e.Phase() == ports.AuditPhaseFinalized {
			return
		}
	}
	t.Fatalf("transfer recover all 必须写入 CapTransfer Finalized 审计条目")
}

func assertMCPTransferRecoverAllPruneRejected(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	res2, body2 := callEngineMCPTool(t, srv, 2, protocol.ToolNameTransfer, map[string]any{"action": "recover", "all": true, "prune_superseded": true})
	if !res2.IsError || body2["code"] != "elicitation_unsupported" || body2["approval_challenge"] != nil {
		t.Fatalf("recover all(prune_superseded=true) 期望 elicitation_unsupported 且零 challenge，实际=%+v", body2)
	}
	res3, body3 := callEngineMCPTool(t, srv, 3, protocol.ToolNameTransfer, map[string]any{
		"action": "recover", "all": true, "prune_superseded": true,
		"approval": map[string]any{"verdict": "allow"},
	})
	if !res3.IsError || body3["code"] != "invalid_params" {
		t.Fatalf("recover all 携带废弃 approval 入参期望 invalid_params，实际=%+v", body3)
	}
}

func assertMCPTransferInspectByHandleToken(t *testing.T) {
	t.Helper()
	rig2, srv2 := newEngineMCPRig(t, security.RiskDangerous, false, 4096)
	defer rig2.close(t)
	if _, err := srv2.Prepare(context.Background()); err != nil {
		t.Fatalf("Prepare(srv2): %v", err)
	}
	startArgs := map[string]any{"action": "start", "target": "ops@10.20.0.1:22", "direction": "upload", "remote_path": "/srv/tok.bin", "total_bytes": 16}
	startRes, startBody := callEngineMCPTool(t, srv2, 4, protocol.ToolNameTransfer, startArgs)
	if startRes.IsError {
		t.Fatalf("transfer start 失败: %+v", startBody)
	}
	tok, _ := startBody["handle_token"].(string)
	resInsp, inspBody := callEngineMCPTool(t, srv2, 5, protocol.ToolNameTransfer, map[string]any{
		"action": "inspect", "target": "ops@10.20.0.1:22", "handle_token": tok,
	})
	if resInsp.IsError || inspBody["transfer_id"] != startBody["transfer_id"] {
		t.Fatalf("仅凭 handle_token inspect 失败: isErr=%v body=%+v", resInsp.IsError, inspBody)
	}
}

func TestEngineMCP_OutcomeUnknownStdinMaxOutputAndTargets(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	t.Run("outcome_unknown_maps_to_non_retryable_uncertain_outcome", func(t *testing.T) {
		assertOutcomeUnknownMapping(t, rig, srv, errors.New("ssh transport disconnect"))
		assertOutcomeUnknownMapping(t, rig, srv, nil)
	})

	t.Run("exec_privileged_stdin_max_output_clamp_and_batch_stdin_rejected", func(t *testing.T) {
		assertExecPrivilegedStdinAndMaxOutputCap(t, rig, srv)
	})

	t.Run("managed_target_metadata_and_adhoc_synthetic_node_ids", func(t *testing.T) {
		assertTargetMetadataAndAdHocSyntheticIDs(t, ctx, rig, srv)
	})
}

func assertExecPrivilegedStdinAndMaxOutputCap(t *testing.T, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	const payloadBetweenDefaultAndMaxOutputCap = 2 << 20
	rig.dialer.mu.Lock()
	rig.dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write(bytes.Repeat([]byte("A"), payloadBetweenDefaultAndMaxOutputCap))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	rig.dialer.mu.Unlock()

	resPriv, privBody := callEngineMCPTool(t, srv, 30, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec_privileged", "target": "ops@10.20.0.1:22", "command": "cat",
		"privilege_method": "sudo", "non_interactive": true, "stdin": "priv-stdin-payload",
		"max_output_bytes": uint64(16 << 20),
	})
	if resPriv.IsError || privBody["truncated"] == true || len(privBody["stdout"].(string)) != payloadBetweenDefaultAndMaxOutputCap {
		t.Fatalf("exec_privileged(16MiB->8MiB 钳位) 失配: isErr=%v trunc=%v len=%d", resPriv.IsError, privBody["truncated"], len(privBody["stdout"].(string)))
	}
	rig.dialer.mu.Lock()
	gotStdin := rig.dialer.lastStdin
	rig.dialer.onCmd = nil
	rig.dialer.mu.Unlock()
	if gotStdin != "priv-stdin-payload" {
		t.Fatalf("exec_privileged 未透传 stdin: got=%q", gotStdin)
	}
	resHuge, hugeBody := callEngineMCPTool(t, srv, 32, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ops@10.20.0.1:22", "command": "true",
		"max_output_bytes": uint64(math.MaxUint64),
	})
	if !resHuge.IsError || hugeBody["code"] != "invalid_params" {
		t.Fatalf("MaxUint64 max_output_bytes 必须安全返回 invalid_params: isErr=%v body=%+v", resHuge.IsError, hugeBody)
	}
	resBatchStdin, batchStdinBody := callEngineMCPTool(t, srv, 31, protocol.ToolNameTerminalExec, map[string]any{
		"action": "batch_exec", "targets": []string{"ops@10.20.0.1:22"}, "command": "hostname", "stdin": "unsupported",
	})
	if !resBatchStdin.IsError || batchStdinBody["code"] != "invalid_params" {
		t.Fatalf("batch_exec 非空 stdin 必须拒绝为 invalid_params: isErr=%v body=%+v", resBatchStdin.IsError, batchStdinBody)
	}
}

func assertOutcomeUnknownMapping(t *testing.T, rig *fullSimRig, srv *engine.MCPServer, causeErr error) {
	t.Helper()
	rig.dialer.mu.Lock()
	rig.dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		unk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "transport_lost", "connection dropped mid-command")
		return unk, causeErr
	}
	rig.dialer.mu.Unlock()
	for _, args := range []map[string]any{
		{"action": "exec", "target": "ops@10.20.0.1:22", "command": "reboot"},
		{"action": "exec_privileged", "target": "ops@10.20.0.1:22", "command": "reboot", "privilege_method": "sudo", "non_interactive": true},
	} {
		res, body := callEngineMCPTool(t, srv, 25, protocol.ToolNameTerminalExec, args)
		if !res.IsError || body["code"] != "uncertain_outcome" || body["uncertain"] != true || body["retryable"] == true {
			t.Fatalf("%v OutcomeUnknown 分类错误: isErr=%v body=%+v", args["action"], res.IsError, body)
		}
	}
}

func assertTargetMetadataAndAdHocSyntheticIDs(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-tag")
	ep, _ := netaddr.ParseEndpoint("10.20.0.9:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-tag")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
	nID, _ := inventory.ParseNodeID("tagged-web")
	webTag, _ := inventory.ParseTag("web")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged(),
		Tags: []inventory.Tag{webTag}, Execution: algebraic.Some(execution.DefaultServerLaunchProfile()),
	})
	if _, err := rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hostObj}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	if _, err := rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: identObj}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if _, err := rig.eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: nodeObj}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	resolvedTagged, err := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "tagged-web"})
	if err != nil {
		t.Fatalf("ResolveTarget tagged-web: %v", err)
	}
	cmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "hostname",
	})
	if _, err := rig.eng.Automation().BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{resolvedTagged}, ExcludeTags: []inventory.Tag{webTag}, Command: cmd,
	}); err == nil {
		t.Fatalf("ExcludeTags=[web] 必须过滤掉带 web 标签的托管目标")
	}
	stID, _ := playbook.ParseStepID("web-only")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo web"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "web-only", Action: shAct, WhenTags: []inventory.Tag{webTag}})
	pbID, _ := playbook.ParsePlaybookID("pb-tags")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-tags", OnError: playbook.OnErrorFailFast,
		Target: pbSel, Steps: algebraic.NewNonEmpty(st),
	})
	pbRes, err := rig.eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, Targets: []engine.ResolvedTarget{resolvedTagged}})
	if err != nil || len(pbRes.Report().Nodes()) != 1 || pbRes.Report().Nodes()[0].Steps()[0].Status() != playbook.StepStatusChanged {
		t.Fatalf("Playbook when_tags=[web] 应在托管目标上执行变更而非跳过: res=%+v err=%v", pbRes, err)
	}

	adhocSpecs := []string{"ops@[::1]:22", "ops@127.0.0.1:2221", "ops@127.0.0.1:2222"}
	resolvedAdHoc := make([]engine.ResolvedTarget, 0, len(adhocSpecs))
	for _, sp := range adhocSpecs {
		rt, rErr := rig.eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: sp})
		if rErr != nil {
			t.Fatalf("ResolveTarget(%s): %v", sp, rErr)
		}
		resolvedAdHoc = append(resolvedAdHoc, rt)
	}
	engBatch, err := rig.eng.Automation().BatchExec(ctx, engine.BatchExecRequest{Targets: resolvedAdHoc, Command: cmd})
	if err != nil || len(engBatch.Results()) != 3 {
		t.Fatalf("Engine BatchExec(IPv6+多端口 AdHoc) 失配: len=%d err=%v", len(engBatch.Results()), err)
	}
	resMCPBatch, mcpBatchBody := callEngineMCPTool(t, srv, 35, protocol.ToolNameTerminalExec, map[string]any{
		"action": "batch_exec", "targets": adhocSpecs, "command": "hostname",
	})
	if resMCPBatch.IsError {
		t.Fatalf("MCP batch_exec(IPv6+多端口 AdHoc) 失败: %+v", mcpBatchBody)
	}
}

func TestEngine_SSHApprovalContractAndPhase5Facades(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("ssh_explicit_approval_port_contract", func(t *testing.T) {
		assertSSHApprovalRoundTrip(t, ctx)
	})

	t.Run("phase5_facades_end_to_end", func(t *testing.T) {
		assertPhase5FacadesEndToEnd(t, ctx)
	})
}

func assertSSHApprovalRoundTrip(t *testing.T, ctx context.Context) {
	t.Helper()
	rig, _, _ := newApprovalHTTPRig(t, 4096)
	defer rig.close(t)

	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	cancelApprover := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	cancelApprover.SetDecision(ports.ApprovalDecisionCanceled)

	var stdout bytes.Buffer
	_, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "ops@10.10.0.1:22", Command: "uname", Stdout: &stdout})
	if !errors.Is(err, engine.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("Exec 无审批通道必须匹配 ErrApprovalRequired + ErrApprovalChannelUnavailable，实际=%v", err)
	}
	_, cancelErr := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "ops@10.10.0.1:22", Command: "uname", Stdout: &stdout, Approver: cancelApprover,
	})
	if !errors.Is(cancelErr, engine.ErrApprovalCanceled) || !errors.Is(cancelErr, engine.ErrApprovalRejected) {
		t.Fatalf("Exec 取消审批必须匹配 ErrApprovalCanceled + ErrApprovalRejected，实际=%v", cancelErr)
	}
	if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "ops@10.10.0.1:22", Command: "uname", Stdout: &stdout, Approver: approver,
	}); err != nil {
		t.Fatalf("Exec 携带 Approved Approver 失败: %v", err)
	}

	_, err = rig.eng.Session().RunSSH(ctx, engine.RunSSHRequest{TargetSpec: "ops@10.10.0.1:22", Command: "id", Stdout: &stdout})
	if !errors.Is(err, engine.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("RunSSH 无审批通道必须匹配 ErrApprovalRequired + ErrApprovalChannelUnavailable，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunSSH(ctx, engine.RunSSHRequest{
		TargetSpec: "ops@10.10.0.1:22", Command: "id", Stdout: &stdout, Approver: approver,
	}); err != nil {
		t.Fatalf("RunSSH 携带 Approved Approver 失败: %v", err)
	}

	_, err = rig.eng.Session().InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec: "ops@10.10.0.1:22", RequestTTY: engine.RequestTTYNo, Stdout: &stdout,
	})
	if !errors.Is(err, engine.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("InteractiveSSH 无审批通道必须匹配 ErrApprovalRequired + ErrApprovalChannelUnavailable，实际=%v", err)
	}
	if _, err := rig.eng.Session().InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec: "ops@10.10.0.1:22", RequestTTY: engine.RequestTTYNo, Stdout: &stdout, Approver: approver,
	}); err != nil {
		t.Fatalf("InteractiveSSH 携带 Approved Approver 失败: %v", err)
	}
}

func assertPhase5FacadesEndToEnd(t *testing.T, ctx context.Context) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261129)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	defer func() { _ = auditSink.Close() }()
	scopedFS := sim.NewSimScopedRootFS(clk)
	remoteFS := sim.NewSimRemoteFS(clk)
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	vault := sim.NewUninitializedSimVault(rng.Fork())
	interact := sim.NewSimInteractionPort(true)
	interact.SetReplies("ok", []byte("interactive-master-pass"))

	fp, _ := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	pubInfo, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm: "ssh-ed25519", Fingerprint: fp, WireBlob: []byte("ed25519-pub-blob"), Comment: "ops@test",
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo: %v", err)
	}
	keyPath, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519_enc")
	signer := sim.NewSimKeySigner()
	signer.AddKey(pubInfo, keyPath.String())

	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}
	var zeroLocalID ports.LocalIdentityInfo
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:       clk,
			Entropy:     rng.Fork(),
			ScopedFS:    scopedFS,
			Interaction: interact,
			Env:         sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			Control:     vault,
			KeySigner:   signer,
			KnownStores: []string{"local"},
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New phase5: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	assertPhase5VaultAndKeyEnroll(t, ctx, eng, interact, keyPath)
	assertPhase5GetPendingRealPathAndMCPClose(t, ctx, eng, remoteFS, fp)
}

func assertPhase5VaultAndKeyEnroll(t *testing.T, ctx context.Context, eng *engine.Engine, interact *sim.SimInteractionPort, keyPath inventory.KeyPathSpec) {
	t.Helper()
	prompt, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "Vault", Prompt: "Enter master passphrase"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest: %v", err)
	}
	assertPhase5VaultInteractiveControls(t, ctx, eng, prompt)
	assertPhase5KeyEnrollAndVaultSaga(t, ctx, eng, interact, keyPath, prompt)
}

func assertPhase5VaultInteractiveControls(t *testing.T, ctx context.Context, eng *engine.Engine, prompt ports.SecretPromptRequest) {
	t.Helper()
	if err := eng.Vault().VaultInitInteractive(ctx, engine.InteractiveVaultOpRequest{Prompt: prompt, ConfirmPrompt: algebraic.Some(prompt)}); err != nil {
		t.Fatalf("VaultInitInteractive: %v", err)
	}
	if err := eng.Vault().VaultLock(ctx, engine.VaultOpRequest{}); err != nil {
		t.Fatalf("VaultLock: %v", err)
	}
	if err := eng.Vault().VaultUnlockInteractive(ctx, engine.InteractiveVaultOpRequest{Prompt: prompt}); err != nil {
		t.Fatalf("VaultUnlockInteractive: %v", err)
	}
	if err := eng.Vault().VaultLock(ctx, engine.VaultOpRequest{}); err != nil {
		t.Fatalf("VaultLock 2: %v", err)
	}
	if err := eng.Vault().VaultUnlockFromBytes(ctx, engine.VaultOpRequest{}, []byte("interactive-master-pass")); err != nil {
		t.Fatalf("VaultUnlockFromBytes: %v", err)
	}
	if err := eng.Vault().WithPromptedSecret(ctx, prompt, func(box *secret.SecretBox) error {
		if !box.IsValid() {
			return errors.New("prompted SecretBox invalid")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithPromptedSecret: %v", err)
	}
}

func assertPhase5KeyEnrollAndVaultSaga(t *testing.T, ctx context.Context, eng *engine.Engine, interact *sim.SimInteractionPort, keyPath inventory.KeyPathSpec, prompt ports.SecretPromptRequest) {
	t.Helper()
	uOps, _ := option.ParseUsername("ops")
	id1, _ := inventory.ParseIdentityID("enc-key-1")
	if res1, err := eng.Inventory().EnrollEncryptedPrivateKeyIdentityFromBytes(ctx, engine.EnrollEncryptedPrivateKeyRequest{
		IdentityID: id1, User: uOps, KeyPath: keyPath, TargetStore: "local",
	}, []byte("key-pass-1")); err != nil || !res1.IsValid() {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentityFromBytes: res=%+v err=%v", res1, err)
	}
	id2, _ := inventory.ParseIdentityID("enc-key-2")
	interact.SetReplies("ok", []byte("key-pass-2"))
	if res2, err := eng.Inventory().EnrollEncryptedPrivateKeyIdentity(ctx, engine.EnrollEncryptedPrivateKeyRequest{
		IdentityID: id2, User: uOps, KeyPath: keyPath, TargetStore: "local", Prompt: prompt,
	}); err != nil || !res2.IsValid() {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentity: res=%+v err=%v", res2, err)
	}
	id3, _ := inventory.ParseIdentityID("enc-key-3")
	if err := secret.WithBytes([]byte("key-pass-3"), func(box *secret.SecretBox) error {
		r3, e3 := eng.Inventory().EnrollEncryptedPrivateKeyIdentityWithSecret(ctx, engine.EnrollEncryptedPrivateKeyRequest{
			IdentityID: id3, User: uOps, KeyPath: keyPath, TargetStore: "local",
		}, box)
		if e3 != nil || !r3.IsValid() {
			return errors.New("EnrollEncryptedPrivateKeyIdentityWithSecret failed")
		}
		return nil
	}); err != nil {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentityWithSecret: %v", err)
	}

	pwRef, _ := secret.ParseRef("local/saga-pw-1")
	idSaga, _ := inventory.ParseIdentityID("id-saga")
	if sagaRes, err := eng.Vault().ExecuteVaultSagaFromBytes(ctx, engine.VaultSagaRequest{
		NewRef: pwRef,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			auth, _ := inventory.NewAuthPassword(newRef)
			ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSaga, User: uOps, Auth: auth})
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: snap.Graph().Hosts(), Identities: append(snap.Graph().Identities(), ident), Nodes: snap.Graph().Nodes(),
			})
		},
	}, []byte("saga-secret-1")); err != nil || !sagaRes.IsValid() {
		t.Fatalf("ExecuteVaultSagaFromBytes: res=%+v err=%v", sagaRes, err)
	}
	interact.SetReplies("ok", []byte("saga-secret-2"))
	if rotRes, err := eng.Vault().RotateSecretInteractive(ctx, engine.InteractiveRotateSecretRequest{
		Prompt: prompt, Rotate: engine.RotateSecretRequest{OldRef: pwRef, TargetStore: "local"},
	}); err != nil || !rotRes.IsValid() {
		t.Fatalf("RotateSecretInteractive: res=%+v err=%v", rotRes, err)
	}
}

func assertPhase5GetPendingRealPathAndMCPClose(t *testing.T, ctx context.Context, eng *engine.Engine, remoteFS *sim.SimRemoteFS, fp inventory.KeyFingerprint) {
	t.Helper()
	assertPhase5PendingEnrollAndGets(t, ctx, eng, fp)
	assertPhase5RealPathReadLinkAndMCPClose(t, ctx, eng, remoteFS)
}

func assertPhase5PendingEnrollAndGets(t *testing.T, ctx context.Context, eng *engine.Engine, fp inventory.KeyFingerprint) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-enroll")
	ep, _ := netaddr.ParseEndpoint("10.30.0.5:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	id1, _ := inventory.ParseIdentityID("enc-key-1")
	nID, _ := inventory.ParseNodeID("enrolled-node")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(id1), Origin: inventory.NewOriginManaged(),
	})
	enrollRes, err := eng.Inventory().WithPendingEnrollment(ctx, engine.PendingEnrollmentRequest{
		Host: algebraic.Some(hostObj), Node: nodeObj, TTL: algebraic.FromStdDuration(time.Minute),
	}, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, pErr := lease.Probe(lCtx, func(context.Context) (inventory.KeyFingerprint, error) { return fp, nil }); pErr != nil {
			return pErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	})
	if err != nil || !enrollRes.IsValid() {
		t.Fatalf("WithPendingEnrollment: res=%+v err=%v", enrollRes, err)
	}
	if h, _, err := eng.Inventory().GetHost(ctx, hID, engine.InventoryQueryRequest{}); err != nil || !h.ID().Equal(hID) {
		t.Fatalf("GetHost: h=%+v err=%v", h, err)
	}
	if ident, _, err := eng.Inventory().GetIdentity(ctx, id1, engine.InventoryQueryRequest{}); err != nil || !ident.ID().Equal(id1) {
		t.Fatalf("GetIdentity: ident=%+v err=%v", ident, err)
	}
	if n, _, err := eng.Inventory().GetNode(ctx, nID, engine.InventoryQueryRequest{}); err != nil || !n.ID().Equal(nID) {
		t.Fatalf("GetNode: n=%+v err=%v", n, err)
	}
}

func assertPhase5RealPathReadLinkAndMCPClose(t *testing.T, ctx context.Context, eng *engine.Engine, remoteFS *sim.SimRemoteFS) {
	t.Helper()
	dir, _ := pathalg.ParseRemotePath("/srv")
	_ = remoteFS.MkdirAll(ctx, dir, 0o755)
	targetFile, _ := pathalg.ParseRemotePath("/srv/real.txt")
	linkPath, _ := pathalg.ParseRemotePath("/srv/link.txt")
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "enrolled-node"}}
	if _, err := eng.Transfer().WriteRemoteFile(ctx, engine.RemoteFileWriteRequest{RemoteCall: rc, Path: targetFile, Content: []byte("hi")}); err != nil {
		t.Fatalf("WriteRemoteFile: %v", err)
	}
	if err := remoteFS.PutSymlink(linkPath, "/srv/real.txt"); err != nil {
		t.Fatalf("PutSymlink: %v", err)
	}
	if rp, err := eng.Transfer().RealPathRemote(ctx, engine.RemotePathOpRequest{RemoteCall: rc, Path: linkPath}); err != nil || rp.String() != "/srv/real.txt" {
		t.Fatalf("RealPathRemote: rp=%q err=%v", rp, err)
	}
	if rl, err := eng.Transfer().ReadLinkRemote(ctx, engine.RemotePathOpRequest{RemoteCall: rc, Path: linkPath}); err != nil || rl != "/srv/real.txt" {
		t.Fatalf("ReadLinkRemote: rl=%q err=%v", rl, err)
	}
	mcpSrv, err := eng.NewMCPServer(engine.MCPConfig{})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := mcpSrv.Prepare(ctx); err != nil {
		t.Fatalf("MCPServer.Prepare: %v", err)
	}
	if resOpen, openBody := callEngineMCPTool(t, mcpSrv, 90, protocol.ToolNameTerminalSession, map[string]any{
		"action": "open", "target": "enrolled-node", "term": "xterm",
	}); resOpen.IsError {
		t.Fatalf("terminal_session open: %+v", openBody)
	}
	if err := mcpSrv.Close(ctx); err != nil {
		t.Fatalf("MCPServer.Close: %v", err)
	}
	if !mcpSrv.IsClosed() {
		t.Fatalf("MCPServer 应已关闭")
	}
}
