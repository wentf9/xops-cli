package sftpshell

import (
	"context"
	jsonv2 "encoding/json/v2"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
)

// listCaptureStub 仅实现 TransferClient 中 ListRemoteDir 记录逻辑，供白盒验证 listRemoteForComplete
// 与 prefetchRemoteCompleteCooked 在预解析 Target 与 TargetSpec 双模式下的 RemoteCall / PromptMode 契约。
type listCaptureStub struct {
	TransferClient
	listReqs []engine.RemotePathOpRequest
	entries  []engine.RemoteDirEntry
}

func (c *listCaptureStub) ListRemoteDir(_ context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	c.listReqs = append(c.listReqs, req)
	return engine.ListDirResult{Path: req.Path, Entries: c.entries}, nil
}

func mustWhiteboxDirEntry(t *testing.T, name string, fileType engine.RemoteFileType) engine.RemoteDirEntry {
	t.Helper()
	raw := `{"name":"` + name + `","file_type":"` + fileType.String() + `","size":4,"mode":420,"mod_time":"2026-06-01T10:00:00Z"}`
	var e engine.RemoteDirEntry
	if err := jsonv2.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatalf("Unmarshal RemoteDirEntry(%s): %v", name, err)
	}
	return e
}

// TestShell_ListRemoteForComplete_PreResolvedTargetAndTargetSpecModes 白盒验证：
//  1. 预解析目标启动态（targetSpec=="" 且 CLIOptions 未设置）下，listRemoteForComplete 直接复用 s.remoteCall(nil)
//     且置 PromptMode=PrivilegePromptDeny，即使无静态 PasswordRef 也不再降级 Policy 为 NonInteractive；
//  2. TargetSpec 启动态下，listRemoteForComplete 原样保留 s.cliOptions（含显式 BatchMode=false 与 Port），
//     严禁注入 BatchMode=yes 击穿连接池 PlanDigest；
//  3. 非提权预解析目标携带 PromptMode=PrivilegePromptDeny 正常返回目录条目；
//  4. PrivilegePromptForce 下 prefetchRemoteCompleteCooked 直接跳过远端 ListRemoteDir 并写入空缓存占位。
func TestShell_ListRemoteForComplete_PreResolvedTargetAndTargetSpecModes(t *testing.T) {
	initRemote, err := pathalg.ParseRemotePath("/work")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	entry := mustWhiteboxDirEntry(t, "app.conf", engine.RemoteFileRegular)

	assertPreResolvedTargetModeComplete(t, initRemote, sudoPol, entry)
	assertTargetSpecModePreservesExplicitCLIOptions(t, initRemote, sudoPol, entry)
	assertForcePromptModeSkipsPrefetch(t, initRemote, sudoPol, entry)
}

func assertPreResolvedTargetModeComplete(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
	entry engine.RemoteDirEntry,
) {
	t.Helper()
	// (a) 预解析 Target + 交互式 sudo（无静态 PasswordRef）：必须置 PromptMode=Deny，且不得改写 Policy 为 NonInteractive。
	stub := &listCaptureStub{entries: []engine.RemoteDirEntry{entry}}
	s := &Shell{
		eng:       stub,
		remoteDir: initRemote,
		privilege: engine.TransferPrivilegeOptions{
			Policy:     algebraic.Some(sudoPol),
			PromptMode: engine.PrivilegePromptOnDemand,
		},
		valid: true,
	}
	got, err := s.listRemoteForComplete(context.Background(), "")
	if err != nil {
		t.Fatalf("预解析目标 sudo listRemoteForComplete 失败: %v", err)
	}
	if len(got) != 1 || got[0].Name != "app.conf" || len(stub.listReqs) != 1 {
		t.Fatalf("返回条目或请求数异常: got=%+v reqs=%d", got, len(stub.listReqs))
	}
	req := stub.listReqs[0]
	wantRC := s.remoteCall(nil)
	if req.TargetSpec != wantRC.TargetSpec || req.TargetSpec != "" || !req.CLIOptions.IsUnset() || req.CLIOptions.BatchMode().IsSome() {
		t.Fatalf("预解析目标模式必须原样复用 s.remoteCall(nil)，实际 TargetInput=%+v", req.TargetInput)
	}
	if req.Privilege.PromptMode != engine.PrivilegePromptDeny {
		t.Fatalf("期望 PromptMode=PrivilegePromptDeny，实际=%v", req.Privilege.PromptMode)
	}
	pol, ok := req.Privilege.Policy.Get()
	if !ok || pol.Method() != inventory.PrivilegePolicySudo || pol.NonInteractive() {
		t.Fatalf("预解析目标不得把无静态凭据的 sudo 改写为 NonInteractive，实际=%+v", req.Privilege.Policy)
	}
	if s.privilege.PromptMode != engine.PrivilegePromptOnDemand {
		t.Fatalf("不得修改会话自身 s.privilege.PromptMode，实际=%v", s.privilege.PromptMode)
	}

	// (b) 预解析 Target + 非提权：PromptMode=PrivilegePromptDeny 正常放行。
	stubPlain := &listCaptureStub{entries: []engine.RemoteDirEntry{entry}}
	sPlain := &Shell{eng: stubPlain, remoteDir: initRemote, valid: true}
	gotPlain, err := sPlain.listRemoteForComplete(context.Background(), "")
	if err != nil || len(gotPlain) != 1 {
		t.Fatalf("预解析目标非提权 listRemoteForComplete 失败: got=%+v err=%v", gotPlain, err)
	}
	if stubPlain.listReqs[0].Privilege.PromptMode != engine.PrivilegePromptDeny || stubPlain.listReqs[0].Privilege.Policy.IsSome() {
		t.Fatalf("非提权 Tab 补全期望 PromptMode=Deny 且 Policy=None，实际=%+v", stubPlain.listReqs[0].Privilege)
	}
}

func assertTargetSpecModePreservesExplicitCLIOptions(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
	entry engine.RemoteDirEntry,
) {
	t.Helper()
	stub := &listCaptureStub{entries: []engine.RemoteDirEntry{entry}}
	cliOpts := option.UnsetOptionLayer().WithPort(2200).WithBatchMode(false)
	s := &Shell{
		eng:        stub,
		targetSpec: "web-1",
		cliOptions: cliOpts,
		remoteDir:  initRemote,
		privilege:  engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol)},
		valid:      true,
	}
	if _, err := s.listRemoteForComplete(context.Background(), ""); err != nil {
		t.Fatalf("TargetSpec listRemoteForComplete 失败: %v", err)
	}
	req := stub.listReqs[0]
	if req.TargetSpec != "web-1" || req.CLIOptions.Port().OrElse(0) != 2200 {
		t.Fatalf("TargetSpec/Port 未原样复用: spec=%q port=%d", req.TargetSpec, req.CLIOptions.Port().OrElse(0))
	}
	if bm, ok := req.CLIOptions.BatchMode().Get(); !ok || bm {
		t.Fatalf("显式 CLI BatchMode=false 绝不可被覆写为 BatchMode=yes，实际=(%v, %v)", bm, ok)
	}
	if req.Privilege.PromptMode != engine.PrivilegePromptDeny {
		t.Fatalf("期望 PromptMode=PrivilegePromptDeny，实际=%v", req.Privilege.PromptMode)
	}
}

func assertForcePromptModeSkipsPrefetch(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
	entry engine.RemoteDirEntry,
) {
	t.Helper()
	stub := &listCaptureStub{entries: []engine.RemoteDirEntry{entry}}
	s := &Shell{
		eng:        stub,
		targetSpec: "web-1",
		remoteDir:  initRemote,
		privilege: engine.TransferPrivilegeOptions{
			Policy:     algebraic.Some(sudoPol),
			PromptMode: engine.PrivilegePromptForce,
		},
		valid: true,
	}
	s.initCompleter()
	s.prefetchRemoteCompleteCooked(context.Background(), "")
	if len(stub.listReqs) != 0 {
		t.Fatalf("PrivilegePromptForce 必须跳过远端 ListRemoteDir，实际调用=%d", len(stub.listReqs))
	}
	res := s.completer.Complete(context.Background(), []rune("cat ap"), len("cat ap"))
	if res.HasNeedRemoteDir {
		t.Fatalf("PrivilegePromptForce 写入空缓存占位后不应再次请求远端目录预取: %+v", res)
	}
}
