package hostkey_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type hostkeyDiagRecorder struct {
	mu      sync.Mutex
	records []ports.DiagnosticRecord
	onEmit  func(ctx context.Context, rec ports.DiagnosticRecord)
}

func (r *hostkeyDiagRecorder) Emit(ctx context.Context, rec ports.DiagnosticRecord) {
	r.mu.Lock()
	r.records = append(r.records, rec)
	cb := r.onEmit
	r.mu.Unlock()
	if cb != nil {
		cb(ctx, rec)
	}
}

func (r *hostkeyDiagRecorder) snapshot() []ports.DiagnosticRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.records)
}

func mustDiagTestPubKey(t *testing.T) ports.PublicKeyInfo {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	sum := sha256.Sum256(sshPub.Marshal())
	pubInfo, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   sshPub.Type(),
		Fingerprint: inventory.KeyFingerprintFromSHA256(sum),
		WireBlob:    sshPub.Marshal(),
	})
	if err != nil {
		t.Fatalf("NewPublicKeyInfo: %v", err)
	}
	return pubInfo
}

func mustDiagKnownHostsDB(t *testing.T, rec ports.DiagnosticSink) *hostkey.KnownHostsDB {
	t.Helper()
	base, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	dir, err := base.JoinComponent("ssh")
	if err != nil {
		t.Fatalf("JoinComponent: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(dir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS:         rootFS,
		DefaultDir:     dir,
		DiagnosticSink: rec,
	})
	if err != nil {
		t.Fatalf("NewKnownHostsDB: %v", err)
	}
	return db
}

func assertHostkeyDiagRecords(t *testing.T, records []ports.DiagnosticRecord, ep netaddr.Endpoint, tid trace.TraceID) {
	t.Helper()
	if len(records) < 3 {
		t.Fatalf("期望至少发射 3 条诊断记录（落盘 + 加载快照 + 核验结果），实际 %d", len(records))
	}
	var sawL1, sawL2 bool
	for _, r := range records {
		if r.Scope() != "sshnet.hostkey" || r.HostLabel() != ep.String() {
			t.Fatalf("诊断记录 Scope/HostLabel 不符: scope=%q host=%q", r.Scope(), r.HostLabel())
		}
		if gotTID, has := r.TraceID().Get(); !has || !gotTID.Equal(tid) {
			t.Fatalf("诊断记录缺少或错配 TraceID: %+v", r)
		}
		sawL1 = sawL1 || r.Level() == 1
		sawL2 = sawL2 || r.Level() == 2
		if strings.Contains(r.Message(), "PRIVATE KEY") {
			t.Fatalf("诊断记录不得包含敏感字段: %q", r.Message())
		}
	}
	if !sawL1 || !sawL2 {
		t.Fatalf("hostkey 诊断记录须同时包含 Level 1 与 Level 2，实际 L1=%t L2=%t", sawL1, sawL2)
	}
}

func TestKnownHostsDB_C3_DiagnosticSink_SanitizedAndLockFree(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var dbRef *hostkey.KnownHostsDB
	ep := tck.MustEndpoint(t, "diag.hostkey.example", 22)
	rec := &hostkeyDiagRecorder{
		onEmit: func(dCtx context.Context, _ ports.DiagnosticRecord) {
			// 验证诊断发射严格位于 WithRoot / 旁路锁之外：回调内重入只读查询不得死锁。
			if dbRef != nil {
				_, _ = dbRef.PreferredAlgorithms(dCtx, ep, option.UnsetKnownHostsList())
			}
		},
	}
	db := mustDiagKnownHostsDB(t, rec)
	dbRef = db
	pubInfo := mustDiagTestPubKey(t)

	tid, err := trace.ParseTraceID("trace-hostkey-c3")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	var zeroOpID trace.OpID
	tracedCtx, err := trace.WithTrace(ctx, tid, zeroOpID)
	if err != nil {
		t.Fatalf("WithTrace: %v", err)
	}
	if err := db.RecordHostKeyWithHash(tracedCtx, ep, pubInfo, option.UnsetKnownHostsList(), true); err != nil {
		t.Fatalf("RecordHostKeyWithHash: %v", err)
	}
	req, err := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint:   ep,
		Presented:  pubInfo,
		Mode:       option.StrictHostKeyCheckingYes,
		KnownHosts: option.UnsetKnownHostsList(),
	})
	if err != nil {
		t.Fatalf("NewHostTrustRequest: %v", err)
	}
	chk, err := db.VerifyHostKeyWithPolicy(tracedCtx, req, option.UnsetKnownHostsList(), option.VerifyHostKeyDNSNo)
	if err != nil || chk.Status() != ports.HostTrustTrusted {
		t.Fatalf("VerifyHostKeyWithPolicy: status=%s err=%v", chk.Status(), err)
	}
	assertHostkeyDiagRecords(t, rec.snapshot(), ep, tid)
}
