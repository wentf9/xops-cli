package audit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"go.uber.org/goleak"
)

// TestQueryFile_MissingEmptyAndZeroSideEffect 验证缺失目录/缺失文件/空文件/纯空行文件均返回空结果，
// 且在文件缺失路径上不产生任何目录或旁路 .lock 文件副作用。
func TestQueryFile_MissingEmptyAndZeroSideEffect(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	auditDest := mustLocalDest(t, "audit.jsonl")

	// 1. 根目录尚不存在：零副作用返回空结果。
	missingPath := filepath.Join(t.TempDir(), "not-created-yet")
	missingDir := mustLocalDir(t, missingPath)
	res, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort,
		RootDir:  missingDir,
		FileName: auditDest,
		Filter:   audit.QueryFilter{Limit: 10},
	})
	if err != nil || res.TotalMatched != 0 || res.Truncated || len(res.Entries) != 0 {
		t.Fatalf("缺失根目录 QueryFile = (%+v, %v), 期望空结果", res, err)
	}
	if _, stErr := os.Lstat(missingPath); !errors.Is(stErr, os.ErrNotExist) {
		t.Fatalf("缺失根目录查询不得创建目录: stErr=%v", stErr)
	}

	// 2. 根目录存在但 audit.jsonl 缺失（及嵌套子目录缺失）：零副作用不生成 .lock。
	rawRoot, rootDir := newPrivateAuditRoot(t)
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	for _, rel := range []string{"audit.jsonl", "nested/sub/audit.jsonl"} {
		res, err = audit.QueryFile(ctx, audit.QuerySpec{
			ScopedFS: fsPort,
			RootDir:  rootDir,
			FileName: mustLocalDest(t, rel),
		})
		if err != nil || res.TotalMatched != 0 || res.Truncated || len(res.Entries) != 0 {
			t.Fatalf("缺失文件 %s QueryFile = (%+v, %v), 期望空结果", rel, res, err)
		}
	}
	if _, stErr := os.Lstat(filepath.Join(rawRoot, "audit.jsonl.lock")); !errors.Is(stErr, os.ErrNotExist) {
		t.Fatalf("缺失审计文件查询不得创建旁路锁: stErr=%v", stErr)
	}

	// 3. 空文件与纯空白行文件均安全返回空结果。
	for name, content := range map[string]string{
		"empty.jsonl":      "",
		"blanklines.jsonl": "\n  \r\n\t\n",
	} {
		if err := os.WriteFile(filepath.Join(rawRoot, name), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
		res, err = audit.QueryFile(ctx, audit.QuerySpec{
			ScopedFS: fsPort,
			RootDir:  rootDir,
			FileName: mustLocalDest(t, name),
			Filter:   audit.QueryFilter{Limit: 5, Tail: true},
		})
		if err != nil || res.TotalMatched != 0 || res.Truncated || len(res.Entries) != 0 {
			t.Fatalf("%s QueryFile = (%+v, %v), 期望空结果", name, res, err)
		}
	}
}

// TestQueryFile_FilteringLimitAndTail 验证多维度组合过滤、大小写与空白容忍、Limit/Tail 裁剪及边界无越界。
func TestQueryFile_FilteringLimitAndTail(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	_, rootDir := newPrivateAuditRoot(t)
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	auditDest := mustLocalDest(t, "audit.jsonl")

	fx := seedFourAuditEntries(t, fsPort, rootDir, auditDest)

	// 1. 无过滤、Limit=0 返回全部 4 条且不截断。
	allRes, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
	})
	if err != nil || allRes.TotalMatched != 4 || allRes.Truncated || len(allRes.Entries) != 4 {
		t.Fatalf("全量查询失配: res=%+v err=%v", allRes, err)
	}

	// 2. Limit >= TotalMatched 不触发 Truncated，且不会越界。
	bigLimit, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
		Filter: audit.QueryFilter{Limit: 10, Tail: true},
	})
	if err != nil || bigLimit.TotalMatched != 4 || bigLimit.Truncated || len(bigLimit.Entries) != 4 {
		t.Fatalf("超总数 Limit 失配: res=%+v err=%v", bigLimit, err)
	}

	// 3. Head 截断（Tail=false, Limit=2）保留前 2 条。
	headRes, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
		Filter: audit.QueryFilter{Limit: 2, Tail: false},
	})
	if err != nil || headRes.TotalMatched != 4 || !headRes.Truncated || len(headRes.Entries) != 2 ||
		!headRes.Entries[0].OperationID().Equal(fx.op1) || !headRes.Entries[1].OperationID().Equal(fx.op2) {
		t.Fatalf("Head 截断失配: res=%+v err=%v", headRes, err)
	}

	// 4. Tail 截断（Tail=true, Limit=2）按原序保留最后 2 条。
	tailRes, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
		Filter: audit.QueryFilter{Limit: 2, Tail: true},
	})
	if err != nil || tailRes.TotalMatched != 4 || !tailRes.Truncated || len(tailRes.Entries) != 2 ||
		!tailRes.Entries[0].OperationID().Equal(fx.op3) || !tailRes.Entries[1].OperationID().Equal(fx.op4) {
		t.Fatalf("Tail 截断失配: res=%+v err=%v", tailRes, err)
	}

	// 5. 多条件过滤（Phase/Outcome/NodeID 含空白与大小写差异 + OperationID + TraceID）。
	comboRes, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
		Filter: audit.QueryFilter{
			Phase:       " FINALIZED ",
			Outcome:     " Succeeded ",
			NodeID:      " NODE-BETA ",
			OperationID: algebraic.Some(fx.op2),
			TraceID:     algebraic.Some(fx.trace1),
			Limit:       1,
		},
	})
	if err != nil || comboRes.TotalMatched != 1 || comboRes.Truncated || len(comboRes.Entries) != 1 ||
		comboRes.Entries[0].Binding().Tool() != "sftp" {
		t.Fatalf("多条件过滤失配: res=%+v err=%v", comboRes, err)
	}

	// 6. 过滤命中 0 条时，Limit>0 + Tail=true 不越界。
	noneRes, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest,
		Filter: audit.QueryFilter{NodeID: "no-such-node", Limit: 3, Tail: true},
	})
	if err != nil || noneRes.TotalMatched != 0 || noneRes.Truncated || len(noneRes.Entries) != 0 {
		t.Fatalf("零命中过滤失配: res=%+v err=%v", noneRes, err)
	}
}

// TestQueryFile_FailClosedErrors 验证非法参数、超字节上限、损坏行、空 JSON 行及符号链接/目录路径均严格失败关闭。
func TestQueryFile_FailClosedErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	fsPort := osfs.NewScopedRootFS()
	rawRoot, rootDir := newPrivateAuditRoot(t)
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	auditDest := mustLocalDest(t, "audit.jsonl")

	assertQueryInvalidArgs(t, ctx, canceledCtx, fsPort, rootDir, auditDest)

	// 1. 损坏 JSON 行与 JSON null 行均返回 audit.ErrCorruptAuditLog。
	for name, content := range map[string]string{
		"corrupt.jsonl": "{not-valid-json}\n",
		"null.jsonl":    "null\n",
	} {
		if err := os.WriteFile(filepath.Join(rawRoot, name), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
		if _, err := audit.QueryFile(ctx, audit.QuerySpec{
			ScopedFS: fsPort, RootDir: rootDir, FileName: mustLocalDest(t, name),
		}); !errors.Is(err, audit.ErrCorruptAuditLog) {
			t.Fatalf("%s 期望 ErrCorruptAuditLog, 实际=%v", name, err)
		}
	}

	// 2. 文件大小超过 MaxBytes 严格返回 ports.ErrLimitExceeded。
	_ = seedFourAuditEntries(t, fsPort, rootDir, auditDest)
	if _, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, MaxBytes: 16,
	}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超 MaxBytes 期望 ErrLimitExceeded, 实际=%v", err)
	}

	// 3. 目标路径为目录时返回 ports.ErrNotRegularFile。
	dirDest := mustLocalDest(t, "not-a-file")
	if err := os.Mkdir(filepath.Join(rawRoot, "not-a-file"), 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: fsPort, RootDir: rootDir, FileName: dirDest,
	}); !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("目标为目录期望 ErrNotRegularFile, 实际=%v", err)
	}

	// 4. 目标路径为符号链接时返回 ports.ErrSymlinkRejected（若当前环境支持创建软链）。
	symDest := mustLocalDest(t, "link.jsonl")
	if symErr := os.Symlink(filepath.Join(rawRoot, "audit.jsonl"), filepath.Join(rawRoot, "link.jsonl")); symErr == nil {
		if _, err := audit.QueryFile(ctx, audit.QuerySpec{
			ScopedFS: fsPort, RootDir: rootDir, FileName: symDest,
		}); !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("目标为软链期望 ErrSymlinkRejected, 实际=%v", err)
		}
	}
}

func assertQueryInvalidArgs(
	t *testing.T,
	ctx, canceledCtx context.Context,
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	auditDest pathalg.LocalRootedDest,
) {
	t.Helper()
	var nilCtx context.Context
	if _, err := audit.QueryFile(nilCtx, audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, 期望 ErrNilContext", err)
	}
	if _, err := audit.QueryFile(canceledCtx, audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx = %v, 期望 context.Canceled", err)
	}
	var (
		zeroOp    security.OperationID
		zeroTrace security.TraceID
	)
	badSpecs := []struct {
		name string
		spec audit.QuerySpec
	}{
		{"nil_fs", audit.QuerySpec{RootDir: rootDir, FileName: auditDest}},
		{"zero_root", audit.QuerySpec{ScopedFS: fsPort, FileName: auditDest}},
		{"zero_file", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir}},
		{"neg_max_bytes", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, MaxBytes: -1}},
		{"huge_max_bytes", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, MaxBytes: 512 << 20}},
		{"neg_limit", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, Filter: audit.QueryFilter{Limit: -1}}},
		{"zero_op_id", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, Filter: audit.QueryFilter{OperationID: algebraic.Some(zeroOp)}}},
		{"zero_trace_id", audit.QuerySpec{ScopedFS: fsPort, RootDir: rootDir, FileName: auditDest, Filter: audit.QueryFilter{TraceID: algebraic.Some(zeroTrace)}}},
	}
	for _, tc := range badSpecs {
		if _, err := audit.QueryFile(ctx, tc.spec); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("%s 返回 %v, 期望 ErrInvalidArgument", tc.name, err)
		}
	}
}

type queryFixtureIDs struct {
	trace1 security.TraceID
	trace2 security.TraceID
	op1    security.OperationID
	op2    security.OperationID
	op3    security.OperationID
	op4    security.OperationID
}

func seedFourAuditEntries(
	t *testing.T,
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	auditDest pathalg.LocalRootedDest,
) queryFixtureIDs {
	t.Helper()
	ent := tck.NewDeterministicEntropy(77)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	fx := queryFixtureIDs{
		trace1: mustTraceID(t, ent),
		trace2: mustTraceID(t, ent),
		op1:    mustOpID(t, ent),
		op2:    mustOpID(t, ent),
		op3:    mustOpID(t, ent),
		op4:    mustOpID(t, ent),
	}
	baseTS := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	entries := []ports.AuditEntry{
		mustCustomAuditEntry(t, procID, fx.trace1, fx.op1, ports.AuditPhaseAuthorized, ports.AuditOutcomePending, security.DecisionKindAllow, "ssh", "exec", "node-alpha", baseTS),
		mustCustomAuditEntry(t, procID, fx.trace1, fx.op2, ports.AuditPhaseFinalized, ports.AuditOutcomeSucceeded, security.DecisionKindAllow, "sftp", "read", "node-beta", baseTS.Add(time.Second)),
		mustCustomAuditEntry(t, procID, fx.trace2, fx.op3, ports.AuditPhaseDenied, ports.AuditOutcomeDenied, security.DecisionKindDeny, "ssh", "exec", "node-alpha", baseTS.Add(2*time.Second)),
		mustCustomAuditEntry(t, procID, fx.trace2, fx.op4, ports.AuditPhaseFinalized, ports.AuditOutcomeAbortedByCrash, security.DecisionKindAllow, "sftp", "write", "node-gamma", baseTS.Add(3*time.Second)),
	}
	if err := fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		for _, e := range entries {
			raw, err := e.CanonicalJSON()
			if err != nil {
				return err
			}
			if err := root.AppendLine(auditDest, 0o600, raw); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("写入种子审计日志失败: %v", err)
	}
	return fx
}

func mustLocalDest(t *testing.T, raw string) pathalg.LocalRootedDest {
	t.Helper()
	d, err := pathalg.ParseLocalRootedDest(raw)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q): %v", raw, err)
	}
	return d
}

func mustTraceID(t *testing.T, ent ports.Entropy) security.TraceID {
	t.Helper()
	id, err := security.NewTraceIDFrom(ent)
	if err != nil {
		t.Fatalf("NewTraceIDFrom: %v", err)
	}
	return id
}

func mustOpID(t *testing.T, ent ports.Entropy) security.OperationID {
	t.Helper()
	id, err := security.NewOperationIDFrom(ent)
	if err != nil {
		t.Fatalf("NewOperationIDFrom: %v", err)
	}
	return id
}

func mustCustomAuditEntry(
	t *testing.T,
	procID ports.ProcessInstanceID,
	traceID security.TraceID,
	opID security.OperationID,
	phase ports.AuditPhase,
	outcome ports.AuditOutcome,
	decision security.DecisionKind,
	tool, action, nodeID string,
	ts time.Time,
) ports.AuditEntry {
	t.Helper()
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       tool,
		Action:     action,
		NodeID:     nodeID,
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	e, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   procID,
		TraceID:     traceID,
		OperationID: opID,
		Phase:       phase,
		Outcome:     outcome,
		Risk:        security.RiskModerate,
		Decision:    decision,
		Binding:     b,
		Timestamp:   ts,
	})
	if err != nil {
		t.Fatalf("NewAuditEntry: %v", err)
	}
	return e
}
