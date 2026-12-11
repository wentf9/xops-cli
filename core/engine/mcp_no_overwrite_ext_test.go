package engine_test

import (
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngineMCP_DefaultFailClosedNoOverwriteMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, false, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	assertMCPFileWriteAndRenameNoOverwrite(t, ctx, rig, srv)
	assertMCPTransferStartNoOverwrite(t, ctx, rig, srv)
	assertMCPTransferSandboxUploadDownloadNoOverwrite(t, ctx, rig, srv)
}

func assertMCPFileWriteAndRenameNoOverwrite(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	target := "ops@10.20.0.1:22"
	seedRemote := func(p, body string) {
		rp, err := pathalg.ParseRemotePath(p)
		if err != nil {
			t.Fatalf("ParseRemotePath(%s): %v", p, err)
		}
		spec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
		if _, err := rig.remoteFS.WriteFileAtomic(ctx, rp, spec, strings.NewReader(body)); err != nil {
			t.Fatalf("WriteFileAtomic(%s): %v", p, err)
		}
	}
	seedRemote("/srv/w.txt", "v1")
	seedRemote("/srv/rn_src.txt", "src-body")
	seedRemote("/srv/rn_dst.txt", "dst-old")

	resDef, bodyDef := callEngineMCPTool(t, srv, 101, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": target, "path": "/srv/w.txt", "content": "v2",
	})
	assertMCPErrorCode(t, "file write default", resDef, bodyDef, "already_exists")

	resExcl, _ := callEngineMCPTool(t, srv, 102, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": target, "path": "/srv/w.txt", "content": "v2", "overwrite": true, "no_clobber": true,
	})
	if !resExcl.IsError {
		t.Fatal("file write overwrite+no_clobber 必须拒绝")
	}

	stRes, stBody := callEngineMCPTool(t, srv, 103, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": target, "path": "/srv/w.txt",
	})
	if stRes.IsError {
		t.Fatalf("file stat 失败: %+v", stBody)
	}
	resCAS, bodyCAS := callEngineMCPTool(t, srv, 104, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": target, "path": "/srv/w.txt", "content": "v2-cas", "expected_anchor": statAnchorFromBody(t, stBody),
	})
	if resCAS.IsError {
		t.Fatalf("file write expected_anchor 应允许 CAS 替换: %+v", bodyCAS)
	}

	resOver, bodyOver := callEngineMCPTool(t, srv, 105, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": target, "path": "/srv/w.txt", "content": "v3-over", "overwrite": true,
	})
	if resOver.IsError {
		t.Fatalf("file write overwrite:true 应成功: %+v", bodyOver)
	}

	rnDef, rnDefBody := callEngineMCPTool(t, srv, 106, protocol.ToolNameFile, map[string]any{
		"action": "rename", "target": target, "old_path": "/srv/rn_src.txt", "new_path": "/srv/rn_dst.txt",
	})
	assertMCPErrorCode(t, "file rename default", rnDef, rnDefBody, "already_exists")

	rnExcl, _ := callEngineMCPTool(t, srv, 107, protocol.ToolNameFile, map[string]any{
		"action": "rename", "target": target, "old_path": "/srv/rn_src.txt", "new_path": "/srv/rn_dst.txt", "overwrite": true, "no_clobber": true,
	})
	if !rnExcl.IsError {
		t.Fatal("file rename overwrite+no_clobber 必须拒绝")
	}

	stDstRes, stDstBody := callEngineMCPTool(t, srv, 108, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": target, "path": "/srv/rn_dst.txt",
	})
	if stDstRes.IsError {
		t.Fatalf("stat rn_dst: %+v", stDstBody)
	}
	rnCAS, rnCASBody := callEngineMCPTool(t, srv, 109, protocol.ToolNameFile, map[string]any{
		"action": "rename", "target": target, "old_path": "/srv/rn_src.txt", "new_path": "/srv/rn_dst.txt", "expected_anchor": statAnchorFromBody(t, stDstBody),
	})
	if rnCAS.IsError {
		t.Fatalf("file rename expected_anchor 应允许 CAS 替换: %+v", rnCASBody)
	}

	seedRemote("/srv/rn_src2.txt", "src2-body")
	rnOver, rnOverBody := callEngineMCPTool(t, srv, 110, protocol.ToolNameFile, map[string]any{
		"action": "rename", "target": target, "old_path": "/srv/rn_src2.txt", "new_path": "/srv/rn_dst.txt", "overwrite": true,
	})
	if rnOver.IsError {
		t.Fatalf("file rename overwrite:true 应成功: %+v", rnOverBody)
	}
}

func assertMCPTransferStartNoOverwrite(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	target := "ops@10.20.0.1:22"
	rp, _ := pathalg.ParseRemotePath("/srv/stream_up.bin")
	spec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if _, err := rig.remoteFS.WriteFileAtomic(ctx, rp, spec, strings.NewReader("old-up")); err != nil {
		t.Fatalf("seed remote stream_up: %v", err)
	}
	writeLocalSandboxFile(t, rig, "stream_dl.bin", "old-dl")

	assertMCPTransferStartUploadNoOverwrite(t, srv, target)
	assertMCPTransferStartDownloadNoOverwrite(t, srv, target)
}

func assertMCPTransferStartUploadNoOverwrite(t *testing.T, srv *engine.MCPServer, target string) {
	t.Helper()
	runStreamUpload := func(baseID int64, extra map[string]any) (protocol.CallToolResult, map[string]any) {
		payload := []byte("new-up")
		args := map[string]any{
			"action": "start", "target": target, "direction": "upload",
			"remote_path": "/srv/stream_up.bin", "total_bytes": len(payload),
		}
		for k, v := range extra {
			args[k] = v
		}
		stRes, stBody := callEngineMCPTool(t, srv, baseID, protocol.ToolNameTransfer, args)
		if stRes.IsError {
			return stRes, stBody
		}
		tok := stBody["handle_token"]
		chRes, chBody := callEngineMCPTool(t, srv, baseID+1, protocol.ToolNameTransfer, map[string]any{
			"action": "chunk", "handle_token": tok, "offset": 0, "data_b64": base64.StdEncoding.EncodeToString(payload),
		})
		if chRes.IsError {
			t.Fatalf("transfer chunk 失败: %+v", chBody)
		}
		return callEngineMCPTool(t, srv, baseID+2, protocol.ToolNameTransfer, map[string]any{
			"action": "commit", "handle_token": tok,
		})
	}
	cDef, cDefBody := runStreamUpload(200, nil)
	assertMCPErrorCode(t, "transfer start(upload) default", cDef, cDefBody, "already_exists")

	cExcl, _ := callEngineMCPTool(t, srv, 205, protocol.ToolNameTransfer, map[string]any{
		"action": "start", "target": target, "direction": "upload", "remote_path": "/srv/stream_up.bin",
		"total_bytes": 6, "overwrite": true, "no_clobber": true,
	})
	if !cExcl.IsError {
		t.Fatal("transfer start overwrite+no_clobber 必须拒绝")
	}

	_, stBody := callEngineMCPTool(t, srv, 206, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": target, "path": "/srv/stream_up.bin",
	})
	cCAS, cCASBody := runStreamUpload(210, map[string]any{"expected_anchor": statAnchorFromBody(t, stBody)})
	if cCAS.IsError {
		t.Fatalf("transfer start(upload) expected_anchor 应成功: %+v", cCASBody)
	}
	cOver, cOverBody := runStreamUpload(220, map[string]any{"overwrite": true})
	if cOver.IsError {
		t.Fatalf("transfer start(upload) overwrite:true 应成功: %+v", cOverBody)
	}
}

func assertMCPTransferStartDownloadNoOverwrite(t *testing.T, srv *engine.MCPServer, target string) {
	t.Helper()
	runStreamDownload := func(baseID int64, extra map[string]any) (protocol.CallToolResult, map[string]any) {
		args := map[string]any{
			"action": "start", "target": target, "direction": "download",
			"remote_path": "/srv/stream_up.bin", "local_dest": "stream_dl.bin",
		}
		for k, v := range extra {
			args[k] = v
		}
		stRes, stBody := callEngineMCPTool(t, srv, baseID, protocol.ToolNameTransfer, args)
		if stRes.IsError {
			return stRes, stBody
		}
		tok := stBody["handle_token"]
		pRes, pBody := callEngineMCPTool(t, srv, baseID+1, protocol.ToolNameTransfer, map[string]any{
			"action": "pull", "handle_token": tok, "max_chunk_bytes": 1024,
		})
		if pRes.IsError {
			t.Fatalf("transfer pull 失败: %+v", pBody)
		}
		return callEngineMCPTool(t, srv, baseID+2, protocol.ToolNameTransfer, map[string]any{
			"action": "commit", "handle_token": tok,
		})
	}
	dlDef, dlDefBody := runStreamDownload(230, nil)
	assertMCPErrorCode(t, "transfer start(download) default", dlDef, dlDefBody, "already_exists")

	dlOver, dlOverBody := runStreamDownload(240, map[string]any{"overwrite": true})
	if dlOver.IsError {
		t.Fatalf("transfer start(download) overwrite:true 应成功: %+v", dlOverBody)
	}
}

func assertMCPTransferSandboxUploadDownloadNoOverwrite(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	target := "ops@10.20.0.1:22"
	writeLocalSandboxFile(t, rig, "one_src.txt", "local-new")
	writeLocalSandboxFile(t, rig, "one_dl.txt", "local-old")
	rp, _ := pathalg.ParseRemotePath("/srv/one_up.txt")
	spec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if _, err := rig.remoteFS.WriteFileAtomic(ctx, rp, spec, strings.NewReader("remote-old")); err != nil {
		t.Fatalf("seed remote one_up: %v", err)
	}

	upDef, upDefBody := callEngineMCPTool(t, srv, 301, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": target, "local_path": "one_src.txt", "remote_path": "/srv/one_up.txt",
	})
	assertMCPErrorCode(t, "transfer upload default", upDef, upDefBody, "already_exists")

	upExcl, _ := callEngineMCPTool(t, srv, 302, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": target, "local_path": "one_src.txt", "remote_path": "/srv/one_up.txt", "overwrite": true, "no_clobber": true,
	})
	if !upExcl.IsError {
		t.Fatal("transfer upload overwrite+no_clobber 必须拒绝")
	}

	upOver, upOverBody := callEngineMCPTool(t, srv, 303, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": target, "local_path": "one_src.txt", "remote_path": "/srv/one_up.txt", "overwrite": true,
	})
	if upOver.IsError || upOverBody["files_uploaded"] != float64(1) {
		t.Fatalf("transfer upload overwrite:true 应成功: isErr=%v body=%+v", upOver.IsError, upOverBody)
	}

	dlDef, dlDefBody := callEngineMCPTool(t, srv, 304, protocol.ToolNameTransfer, map[string]any{
		"action": "download", "target": target, "remote_path": "/srv/one_up.txt", "local_dest": "one_dl.txt",
	})
	assertMCPErrorCode(t, "transfer download default", dlDef, dlDefBody, "already_exists")

	dlExcl, _ := callEngineMCPTool(t, srv, 305, protocol.ToolNameTransfer, map[string]any{
		"action": "download", "target": target, "remote_path": "/srv/one_up.txt", "local_dest": "one_dl.txt", "overwrite": true, "no_clobber": true,
	})
	if !dlExcl.IsError {
		t.Fatal("transfer download overwrite+no_clobber 必须拒绝")
	}

	dlOver, dlOverBody := callEngineMCPTool(t, srv, 306, protocol.ToolNameTransfer, map[string]any{
		"action": "download", "target": target, "remote_path": "/srv/one_up.txt", "local_dest": "one_dl.txt", "overwrite": true,
	})
	if dlOver.IsError || dlOverBody["files_downloaded"] != float64(1) {
		t.Fatalf("transfer download overwrite:true 应成功: isErr=%v body=%+v", dlOver.IsError, dlOverBody)
	}
}

func writeLocalSandboxFile(t *testing.T, rig *fullSimRig, rel, body string) {
	t.Helper()
	dest, err := pathalg.ParseLocalRootedDest(rel)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%s): %v", rel, err)
	}
	if err := rig.scopedFS.WithRoot(rig.transferRoot, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := io.WriteString(w, body)
			return wErr
		})
	}); err != nil {
		t.Fatalf("writeLocalSandboxFile(%s): %v", rel, err)
	}
}

func assertMCPErrorCode(t *testing.T, label string, res protocol.CallToolResult, body map[string]any, wantCode string) {
	t.Helper()
	if !res.IsError || body["code"] != wantCode {
		t.Fatalf("%s 期望 isError=true 且 code=%q，实际 isError=%v body=%+v", label, wantCode, res.IsError, body)
	}
}

func statAnchorFromBody(t *testing.T, body map[string]any) any {
	t.Helper()
	st, ok := body["stat"].(map[string]any)
	if !ok || st["anchor"] == nil {
		t.Fatalf("stat 响应缺少 stat.anchor: %+v", body)
	}
	return st["anchor"]
}
