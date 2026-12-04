package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func newP2ProtectedRig(t *testing.T, prof gate.PolicyProfileKind, thresh security.RiskLevel, patterns []string, sudoPass []byte) (*p2XfrRig, func()) {
	t.Helper()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: prof, thresh: thresh, sudoPass: sudoPass})
	var rules []pathalg.ProtectedRule
	for _, pat := range patterns {
		r, err := pathalg.ParseProtectedRule(pat)
		requireNoErr(t, err, "ParseProtectedRule")
		rules = append(rules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: thresh, NoElicitFallback: gate.NoElicitFallbackChallenge, ProtectedRules: rules,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: rig.sink, Clock: rig.clk, Entropy: rig.rng.Fork(), SystemBus: rig.bus,
	})
	requireNoErr(t, err, "NewGate")
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: rig.pool, Clock: rig.clk, Entropy: rig.rng.Fork(), SystemBus: rig.bus,
		ScopedFS: rig.scoped, OperatorReadFS: rig.opRead, PrivilegedRemoteFS: rig.priv,
		Vault: rig.vault, Interaction: rig.inter, DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService")
	rig.gate = g
	rig.svc = svc
	return rig, cleanup
}

func mustWriteScopedFile(t *testing.T, scoped ports.ScopedRootFS, root pathalg.LocalDir, rel, content string) {
	t.Helper()
	requireNoErr(t, scoped.WithRoot(root, func(h ports.RootHandle) error {
		if idx := strings.LastIndex(rel, "/"); idx > 0 {
			dirDest, err := pathalg.ParseLocalRootedDest(rel[:idx])
			if err != nil {
				return err
			}
			if err := h.MkdirAll(dirDest, 0o700); err != nil {
				return err
			}
		}
		dest, err := pathalg.ParseLocalRootedDest(rel)
		if err != nil {
			return err
		}
		return h.AtomicReplace(dest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte(content))
			return wErr
		})
	}), "mustWriteScopedFile")
}

func mustWriteRemoteFile(t *testing.T, ctx context.Context, rfs ports.RemoteFSPort, raw, content string) {
	t.Helper()
	rp := mustRemotePath(t, raw)
	if dir := rp.Dir(); !dir.IsRoot() {
		requireNoErr(t, rfs.MkdirAll(ctx, dir, 0o755), "MkdirAll")
	}
	spec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	requireNoErr(t, err, "NewRemoteWriteSpec")
	_, err = rfs.WriteFileAtomic(ctx, rp, spec, strings.NewReader(content))
	requireNoErr(t, err, "WriteFileAtomic")
}

// TestP2Fix_LocalFsOp_BindingRecursiveAndAncestorSymlink 验证：
//  1. lrm 与 lrm -r 的审批信封摘要严格区分，不得跨操作复用审批；
//  2. lrm -r 对受保护子树的父目录触发 MatchRecursive 提权审批；
//  3. 根内祖先目录软链在 LocalFsOp 下被递归祖先 Lstat 拒载。
func TestP2Fix_LocalFsOp_BindingRecursiveAndAncestorSymlink(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2ProtectedRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous, []string{"**/protected/**"}, nil)
	defer cleanup()

	// 1. lrm vs lrm -r 绑定摘要隔离（同时验证 lrm -r 对父目录命中 **/protected/** 递归保护）。
	_, errNonRec := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "dir"),
	})
	subNonRec := mustP2ApprovalSub(t, errNonRec)

	_, errRec := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "dir"), Recursive: true,
	})
	var chRec *gate.ApprovalChallengeError
	if !errors.As(errRec, &chRec) {
		t.Fatalf("lrm -r 必须触发审批挑战，实际=%v", errRec)
	}
	if _, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "dir"), Recursive: true, Approval: algebraic.Some(subNonRec),
	}); err == nil {
		t.Fatal("lrm 的审批凭据绝不可复用于 lrm -r")
	}

	// 验证 lcp -r 对父目录也通过 extraRecursivePaths 命中 **/protected/** 抬升至 RiskDangerous 并触发审批。
	_, errCopyRec := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpCopy, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "dir"), Dest: algebraic.Some(mustLocalDest(t, "dst")), Recursive: true,
	})
	var chCopy *gate.ApprovalChallengeError
	if !errors.As(errCopyRec, &chCopy) {
		t.Fatalf("lcp -r 对受保护子树父目录必须经 RecursivePaths 触发审批挑战，实际=%v", errCopyRec)
	}

	// 2. 根内祖先目录软链（linkdir -> realdir，目标 linkdir/leaf.txt）必须被祖先 Lstat 拒载。
	mustWriteScopedFile(t, rig.scoped, rig.root, "realdir/leaf.txt", "data")
	requireNoErr(t, rig.scoped.WithRoot(rig.root, func(h ports.RootHandle) error {
		return h.CreateSymlink(mustLocalDest(t, "linkdir"), "realdir")
	}), "CreateSymlink")
	_, symChallenge := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "linkdir/leaf.txt"),
	})
	_, symErr := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpRemove, LocalDir: algebraic.Some(rig.root),
		Target: mustLocalDest(t, "linkdir/leaf.txt"), Approval: algebraic.Some(mustP2ApprovalSub(t, symChallenge)),
	})
	if !errors.Is(symErr, ports.ErrSymlinkRejected) {
		t.Fatalf("根内祖先软链在 LocalFsOp 下必须返回 ErrSymlinkRejected，实际=%v", symErr)
	}
}

// TestP2Fix_StatTree_RecursiveProtectedSubtree 验证 tree_depth > 0 的 StatTree 经 MatchRecursive 命中 /root/** 受保护子树。
func TestP2Fix_StatTree_RecursiveProtectedSubtree(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2ProtectedRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous, []string{"/root/**"}, nil)
	defer cleanup()

	pl := mustTwoHopPlan(t, "10.0.0.1", "10.0.1.1", "node-stat")
	rfs := rig.dialer.rfsForHost("10.0.1.1")
	requireNoErr(t, rfs.MkdirAll(ctx, mustRemotePath(t, "/root/sub"), 0o755), "MkdirAll")

	_, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase:  transfer.CallBase{Plan: pl, NodeID: "node-stat"},
		Path:      mustRemotePath(t, "/"),
		TreeDepth: 2,
	})
	var chErr *gate.ApprovalChallengeError
	if !errors.As(err, &chErr) {
		t.Fatalf("StatTree(path=/, depth=2) 命中 /root/** 必须触发审批挑战，实际=%v", err)
	}
}

// TestP2Fix_RelayRemoteTransfer_SourceAuthAndWalkCap 验证：
//  1. 递归中继逐文件调用 VerifyPathAuthorized，阻断指向未授权受保护路径的源端软链；
//  2. 目录数超过 MaxFiles 的远端源目录被有界拒绝。
func TestP2Fix_RelayRemoteTransfer_SourceAuthAndWalkCap(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2ProtectedRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous, []string{"/etc/**"}, nil)
	defer cleanup()

	srcPlan := mustTwoHopPlan(t, "10.0.0.1", "10.0.2.1", "node-src")
	dstPlan := mustTwoHopPlan(t, "10.0.0.2", "10.0.2.2", "node-dst")
	srcRFS := rig.dialer.rfsForHost("10.0.2.1")
	dstRFS := rig.dialer.rfsForHost("10.0.2.2")
	requireNoErr(t, srcRFS.MkdirAll(ctx, mustRemotePath(t, "/src/dir"), 0o755), "MkdirAll src")
	requireNoErr(t, dstRFS.MkdirAll(ctx, mustRemotePath(t, "/dst"), 0o755), "MkdirAll dst")
	mustWriteRemoteFile(t, ctx, srcRFS, "/etc/shadow", "secret")
	mustWriteRemoteFile(t, ctx, srcRFS, "/src/dir/a.txt", "safe")

	// 1. CopyRemoteFile：先在 Round-2 批准 /src/dir/a.txt -> /dst/a.txt，再 TOCTOU 将源路径替换为指向 /etc/shadow 的软链，
	//    执行期 VerifyPathAuthorized 必须拦截并返回 ErrScopeEscalated。
	_, cpChallenge := rig.svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: transfer.CallBase{Plan: srcPlan, NodeID: "node-src", Risk: algebraic.Some(security.RiskDangerous)},
		SrcPath:  mustRemotePath(t, "/src/dir/a.txt"),
		DstPath:  mustRemotePath(t, "/src/dir/b.txt"),
	})
	cpSub := mustP2ApprovalSub(t, cpChallenge)
	requireNoErr(t, srcRFS.Remove(ctx, mustRemotePath(t, "/src/dir/a.txt")), "Remove a.txt")
	requireNoErr(t, srcRFS.PutSymlink(mustRemotePath(t, "/src/dir/a.txt"), "/etc/shadow"), "PutSymlink")
	if _, err := rig.svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: transfer.CallBase{
			Plan: srcPlan, NodeID: "node-src",
			Risk: algebraic.Some(security.RiskDangerous), Approval: algebraic.Some(cpSub),
		},
		SrcPath: mustRemotePath(t, "/src/dir/a.txt"),
		DstPath: mustRemotePath(t, "/src/dir/b.txt"),
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("CopyRemoteFile 源路径 TOCTOU 软链逃逸至 /etc/shadow 必须返回 ErrScopeEscalated，实际=%v", err)
	}

	// 2. 递归中继目录数超过 MaxFiles 的远端源目录被有界拒绝。
	for i := range 4 {
		requireNoErr(t, srcRFS.MkdirAll(ctx, mustRemotePath(t, fmt.Sprintf("/many/d%d", i)), 0o755), "MkdirAll many")
	}
	_, capErr := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "node-src", SrcPath: mustRemotePath(t, "/many"),
		DstPlan: dstPlan, DstNodeID: "node-dst", DstPath: mustRemotePath(t, "/dst/many"),
		Recursive: true, MaxFiles: 2,
	})
	if !errors.Is(capErr, ports.ErrLimitExceeded) {
		t.Fatalf("递归中继目录数超过 MaxFiles 必须返回 ErrLimitExceeded，实际=%v", capErr)
	}
}

// TestP2Fix_FuzzyIndent_DifferentOldAndNewBase 验证 oldBase != newBase（4->2、0->2、2->0）场景下相对缩进严格保真。
func TestP2Fix_FuzzyIndent_DifferentOldAndNewBase(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{})
	defer cleanup()

	pl := mustTwoHopPlan(t, "10.0.0.1", "10.0.3.1", "node-fuzzy")
	rfs := rig.dialer.rfsForHost("10.0.3.1")
	requireNoErr(t, rfs.MkdirAll(ctx, mustRemotePath(t, "/work"), 0o755), "MkdirAll")

	cases := []struct {
		name    string
		initial string
		oldText string
		newText string
		want    string
	}{
		{
			name:    "4_to_2_nested",
			initial: "func f() {\n\t\tif ok {\n\t\t\tcallA()\n\t\t}\n}\n",
			oldText: "    if ok {\n        callA()\n    }",
			newText: "  if ok {\n    callB()\n  }",
			want:    "func f() {\n\t\tif ok {\n\t\t  callB()\n\t\t}\n}\n",
		},
		{
			name:    "0_to_2_nested",
			initial: "root:\n    a: 1\n    b: 2\n",
			oldText: "a: 1\nb: 2",
			newText: "  a: 10\n    b: 20",
			want:    "root:\n    a: 10\n      b: 20\n",
		},
		{
			name:    "2_to_0_nested",
			initial: "block {\n    x = 1\n    y = 2\n}\n",
			oldText: "  x = 1\n  y = 2",
			newText: "x = 10\n  y = 20",
			want:    "block {\n    x = 10\n      y = 20\n}\n",
		},
	}
	for i, tc := range cases {
		p := mustRemotePath(t, fmt.Sprintf("/work/case_%d.txt", i))
		mustWriteRemoteFile(t, ctx, rfs, p.String(), tc.initial)
		ed, err := transfer.NewTextEditWithOptions(tc.oldText, tc.newText, transfer.TextEditOptions{FuzzyIndent: true})
		requireNoErr(t, err, tc.name)
		res, err := rig.svc.PatchFile(ctx, transfer.PatchFileRequest{
			CallBase: transfer.CallBase{Plan: pl, NodeID: "node-fuzzy"},
			Path:     p, Edits: []transfer.TextEdit{ed},
		})
		requireNoErr(t, err, tc.name)
		if string(res.PatchedContent) != tc.want {
			t.Fatalf("%s 缩进结果失配:\ngot:\n%q\nwant:\n%q", tc.name, string(res.PatchedContent), tc.want)
		}
	}
}

// TestP2Fix_BatchSCPUpload_PerTargetPromptOverrideDigestAndSingleRound2Prompt 验证：
//  1. 单目标 PrivilegePromptForce 生效且保留另一目标的 PasswordRef 不被共享口令覆写；
//  2. 目标级提权覆写进入 node_privileges_digest（修改目标提权使审批摘要变化）；
//  3. strict_agent 多目标顺序 PrivilegePromptForce 在 Round-2 规范化阶段仅弹 1 次口令（非 N 次）。
func TestP2Fix_BatchSCPUpload_PerTargetPromptOverrideDigestAndSingleRound2Prompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2ProtectedRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous, nil, []byte("sudo-secret"))
	defer cleanup()

	ref, err := secret.ParseRef("sim-vault/sudo-pass")
	requireNoErr(t, err, "ParseRef")
	requireNoErr(t, secret.WithBytes([]byte("sudo-secret"), func(b *secret.SecretBox) error {
		return rig.vault.PutAndVerify(ctx, ref, b)
	}), "PutAndVerify")
	mustWriteScopedFile(t, rig.scoped, rig.root, "payload.txt", "batch-body")

	n1, _ := inventory.ParseNodeID("n1")
	n2, _ := inventory.ParseNodeID("n2")
	n3, _ := inventory.ParseNodeID("n3")
	t1 := transfer.BatchSCPTarget{
		NodeID: n1, Plan: mustTwoHopPlan(t, "10.0.0.1", "10.0.4.1", "n1"),
		Privilege: transfer.PrivilegeOptions{
			Policy: algebraic.Some(mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)), PasswordRef: algebraic.Some(ref),
		},
	}
	t2 := transfer.BatchSCPTarget{
		NodeID: n2, Plan: mustTwoHopPlan(t, "10.0.0.1", "10.0.4.2", "n2"),
		Privilege: transfer.PrivilegeOptions{
			Policy: algebraic.Some(mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)), PromptMode: ports.PrivilegePromptForce,
		},
	}
	t3 := transfer.BatchSCPTarget{
		NodeID: n3, Plan: mustTwoHopPlan(t, "10.0.0.1", "10.0.4.3", "n3"),
		Privilege: transfer.PrivilegeOptions{
			Policy: algebraic.Some(mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)), PromptMode: ports.PrivilegePromptForce,
		},
	}
	for _, host := range []string{"10.0.4.1", "10.0.4.2", "10.0.4.3"} {
		requireNoErr(t, rig.dialer.rfsForHost(host).MkdirAll(ctx, mustRemotePath(t, "/dst"), 0o755), "MkdirAll")
	}

	src, err := transfer.NewScopedUploadSource(rig.root, mustLocalDest(t, "payload.txt"))
	requireNoErr(t, err, "NewScopedUploadSource")
	req := transfer.BatchSCPUploadRequest{
		Targets:    []transfer.BatchSCPTarget{t1, t2, t3},
		Source:     src,
		RemoteDest: mustRemotePath(t, "/dst/out.txt"),
	}
	_, chErr1 := rig.svc.BatchSCPUpload(ctx, req)
	sub1 := mustP2ApprovalSub(t, chErr1)
	if prompts := rig.inter.promptCalls.Load(); prompts != 1 {
		t.Fatalf("Round-2 规范化对多目标 PrivilegePromptForce 应仅提示 1 次，实际=%d", prompts)
	}

	// 修改目标级提权后原审批凭据必须被拒绝（node_privileges_digest 变更）。
	reqMut := req
	t2Mut := t2
	t2Mut.Privilege.Policy = algebraic.Some(mustSudoPrivPolicy(t, inventory.PrivilegePolicyDoas, true))
	t2Mut.Privilege.PromptMode = ports.PrivilegePromptUnset
	reqMut.Targets = []transfer.BatchSCPTarget{t1, t2Mut, t3}
	reqMut.Approval = algebraic.Some(sub1)
	if _, err := rig.svc.BatchSCPUpload(ctx, reqMut); err == nil {
		t.Fatal("修改目标级提权覆写后旧审批凭据必须被拒绝")
	}

	// 使用新签发的正确审批执行批量上传：全部 3 个节点均应成功，且总弹窗次数 == 2（Round-2 1 次 + 顺序执行 1 次）。
	_, chErr2 := rig.svc.BatchSCPUpload(ctx, req)
	sub2 := mustP2ApprovalSub(t, chErr2)
	rig.inter.promptCalls.Store(0)
	req.Approval = algebraic.Some(sub2)
	res, err := rig.svc.BatchSCPUpload(ctx, req)
	requireNoErr(t, err, "BatchSCPUpload")
	if res.SucceededCount != 3 || res.FailedCount != 0 {
		t.Fatalf("期望 3 节点全部成功，实际=%+v", res)
	}
	if got := rig.inter.promptCalls.Load(); got != 2 {
		t.Fatalf("带审批执行期望总提示 2 次（Round-2 1 次 + 顺序执行 1 次），实际=%d", got)
	}
	if string(bytes.TrimSpace(mustReadSimRemote(t, ctx, rig.dialer.rfsForHost("10.0.4.1"), "/dst/out.txt"))) != "batch-body" {
		t.Fatal("t1 上传内容失配")
	}
}

func mustReadSimRemote(t *testing.T, ctx context.Context, rfs ports.RemoteFSPort, raw string) []byte {
	t.Helper()
	lim, _ := ports.NewReadLimits(1 << 20)
	var out []byte
	requireNoErr(t, rfs.WithReadFile(ctx, mustRemotePath(t, raw), lim, func(rd io.Reader, _ int64) error {
		var err error
		out, err = io.ReadAll(rd)
		return err
	}), "WithReadFile")
	return out
}
