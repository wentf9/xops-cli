package ports_test

import (
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func assertJSONRoundTrip[T interface {
	IsValid() bool
	Equal(T) bool
}](t *testing.T, name string, val T, badPayloads ...string) []byte {
	t.Helper()
	raw1, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("%s Marshal 失败: %v", name, err)
	}
	raw2, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil || string(raw1) != string(raw2) {
		t.Fatalf("%s Deterministic(true) 编码非确定性: %s vs %s", name, raw1, raw2)
	}
	var got T
	if err := jsonv2.Unmarshal(raw1, &got); err != nil {
		t.Fatalf("%s Unmarshal 失败 (raw=%s): %v", name, raw1, err)
	}
	if !got.IsValid() || !got.Equal(val) {
		t.Fatalf("%s 往返结果不一致: got=%+v want=%+v", name, got, val)
	}
	var zero T
	if _, err := jsonv2.Marshal(zero, jsonv2.Deterministic(true)); err == nil {
		t.Fatalf("%s 零值 Marshal 必须失败关闭", name)
	}
	for _, raw := range append([]string{`null`, `{}`}, badPayloads...) {
		var dst T
		if err := jsonv2.Unmarshal([]byte(raw), &dst); err == nil || dst.IsValid() {
			t.Fatalf("%s 应拒绝非法 JSON %s，实际 err=%v valid=%v", name, raw, err, dst.IsValid())
		}
	}
	return raw1
}

func TestStoreAndLocalFSJSONCodecs(t *testing.T) {
	rev, _ := ports.ParseRevision("rev-42")
	committed, _ := ports.NewDurabilityCommitted(rev)
	rawDur := assertJSONRoundTrip(t, "DurabilityOutcome(committed)", committed,
		`{"status":"committed"}`,
		`{"status":"committed","revision":"rev-42","extra":1}`,
		`{"status":"not_applied","revision":"rev-42"}`,
	)
	if len(rawDur) == 0 {
		t.Fatal("DurabilityOutcome 编码不应为空")
	}
	andOut, _ := ports.NewDurabilityAppliedNotDurable(algebraic.Some(rev), "fsync failed")
	assertJSONRoundTrip(t, "DurabilityOutcome(applied_not_durable)", andOut,
		`{"status":"applied_not_durable"}`,
	)

	verifyFileImportOptionsCodecs(t)

	lim, _ := ports.NewReadLimits(4096)
	assertJSONRoundTrip(t, "ReadLimits", lim,
		`{"max_bytes":0}`,
		`{"max_bytes":-5}`,
		`{"max_bytes":4096,"extra":1}`,
	)
}

func verifyFileImportOptionsCodecs(t *testing.T) {
	t.Helper()
	var zeroOpts ports.FileImportOptions
	if zeroOpts.IsValid() || !zeroOpts.IsZero() || zeroOpts.FollowIncludes() || zeroOpts.SyncSourceKey() != "" || zeroOpts.SymlinkPolicy() != pathalg.SymlinkReject {
		t.Fatalf("零值 FileImportOptions 必须 fail-closed 无效且 SymlinkPolicy 返 SymlinkReject: %+v", zeroOpts)
	}
	if _, err := jsonv2.Marshal(zeroOpts, jsonv2.Deterministic(true)); err == nil {
		t.Fatal("零值 FileImportOptions Marshal 必须失败关闭")
	}
	defOpts := ports.DefaultFileImportOptions()
	emptyOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{})
	if err != nil || !defOpts.IsValid() || defOpts.IsZero() || defOpts.FollowIncludes() || defOpts.SyncSourceKey() != "" || defOpts.SymlinkPolicy() != pathalg.SymlinkReject || !defOpts.Equal(emptyOpts) {
		t.Fatalf("DefaultFileImportOptions/空规格构造异常: def=%+v empty=%+v err=%v", defOpts, emptyOpts, err)
	}
	rawDef, err := jsonv2.Marshal(defOpts, jsonv2.Deterministic(true))
	if err != nil || string(rawDef) != `{}` {
		t.Fatalf("默认 FileImportOptions JSON 须经 omitzero 编码为 {}，实际: raw=%s err=%v", rawDef, err)
	}
	var gotDef ports.FileImportOptions
	if err := jsonv2.Unmarshal(rawDef, &gotDef); err != nil || !gotDef.Equal(defOpts) {
		t.Fatalf("默认 FileImportOptions JSON 往返失败: got=%+v err=%v", gotDef, err)
	}
	fullOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
		FollowIncludes: true,
		SyncSourceKey:  "  /home/ops/.ssh/config  ",
		SymlinkPolicy:  pathalg.SymlinkFollowOperatorSource,
	})
	if err != nil || !fullOpts.FollowIncludes() || fullOpts.SyncSourceKey() != "/home/ops/.ssh/config" || fullOpts.SymlinkPolicy() != pathalg.SymlinkFollowOperatorSource || fullOpts.Equal(defOpts) {
		t.Fatalf("NewFileImportOptions(full) 异常: (%+v, %v)", fullOpts, err)
	}
	rawFull, err := jsonv2.Marshal(fullOpts, jsonv2.Deterministic(true))
	if err != nil || !strings.Contains(string(rawFull), `"symlink_policy":"follow_operator_source"`) {
		t.Fatalf("FileImportOptions(full) Marshal 失败或缺少 symlink_policy: raw=%s err=%v", rawFull, err)
	}
	var gotFull ports.FileImportOptions
	if err := jsonv2.Unmarshal(rawFull, &gotFull); err != nil || !gotFull.Equal(fullOpts) {
		t.Fatalf("FileImportOptions(full) JSON 往返失败: got=%+v err=%v", gotFull, err)
	}
	verifyFileImportOptionsRejections(t)
}

func verifyFileImportOptionsRejections(t *testing.T) {
	t.Helper()
	relOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{SymlinkPolicy: pathalg.SymlinkContainedRelative})
	if err != nil || relOpts.SymlinkPolicy() != pathalg.SymlinkContainedRelative || relOpts.Equal(ports.DefaultFileImportOptions()) {
		t.Fatalf("SymlinkContainedRelative 构造或 Equal 异常: (%+v, %v)", relOpts, err)
	}
	maxKey := strings.Repeat("k", 1024)
	if okMax, mErr := ports.NewFileImportOptions(ports.FileImportOptionsSpec{SyncSourceKey: maxKey}); mErr != nil || okMax.SyncSourceKey() != maxKey {
		t.Fatalf("1024B SyncSourceKey 须放行: err=%v", mErr)
	}
	for i, badKey := range []string{"   ", "\t", "bad\nkey", "bad\x1b[31m", "bad\u202ekey", string([]byte{0xff}), strings.Repeat("k", 1025)} {
		if _, bErr := ports.NewFileImportOptions(ports.FileImportOptionsSpec{SyncSourceKey: badKey}); !errors.Is(bErr, ports.ErrInvalidArgument) {
			t.Fatalf("非法 SyncSourceKey #%d 须返回 ErrInvalidArgument，实际: %v", i, bErr)
		}
	}
	for _, badJSON := range []string{`null`, `{"sync_source_key":"   "}`, `{"sync_source_key":"bad\nkey"}`, `{"symlink_policy":"bogus"}`, `{"symlink_policy":""}`, `{"symlink_policy":1}`, `{"follow_includes":true,"extra":1}`} {
		var dst ports.FileImportOptions
		if uErr := jsonv2.Unmarshal([]byte(badJSON), &dst); uErr == nil || dst.IsValid() {
			t.Fatalf("FileImportOptions 须拒绝非法 JSON %s，实际 err=%v valid=%v", badJSON, uErr, dst.IsValid())
		}
	}
}

func TestVaultTransportAndRemoteFSJSONCodecs(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte("ed25519-key")))
	pk, _ := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm: "ssh-ed25519", Fingerprint: fp, WireBlob: []byte{0x01, 0x02, 0x03}, Comment: "ci",
	})
	assertJSONRoundTrip(t, "PublicKeyInfo", pk,
		`{"algorithm":"ssh-ed25519","fingerprint":"`+fp.String()+`","wire_blob_b64":"!!!bad!!!"}`,
		`{"algorithm":"ssh-ed25519","fingerprint":"`+fp.String()+`","wire_blob_b64":"AQID","extra":1}`,
	)

	htc, _ := ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
		Status: ports.HostTrustMismatch, Endpoint: ep, Presented: pk,
		ExpectedFingerprints: []inventory.KeyFingerprint{fp}, Reason: "key changed",
	})
	assertJSONRoundTrip(t, "HostTrustCheck", htc,
		`{"status":"trusted","endpoint":"192.0.2.10:22"}`,
	)

	sz, _ := ports.NewTerminalSize(120, 40)
	assertJSONRoundTrip(t, "TerminalSize", sz, `{"cols":0,"rows":24}`, `{"cols":80,"rows":24,"extra":1}`)

	pty, _ := ports.NewPTYRequest("xterm-256color", sz)
	assertJSONRoundTrip(t, "PTYRequest", pty, `{"term":"xterm"}`, `{"term":"xterm","size":{"cols":80,"rows":24},"extra":1}`)

	fwd, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.5:80")
	assertJSONRoundTrip(t, "ForwardSpec(local/tcp)", fwd,
		`{"direction":"local","bind_addr":"127.0.0.1:8080"}`,
		`{"direction":"local","bind_addr":"127.0.0.1:8080","target_addr":"10.0.0.5:80"}`,
		`{"direction":"dynamic","bind_kind":"tcp","bind_addr":"127.0.0.1:1080","target_addr":"bad"}`,
		`{"direction":"remote","bind_kind":"unix","bind_addr":"/run/r.sock"}`,
		`{"direction":"remote","bind_kind":"tcp","bind_addr":"0.0.0.0:1080","target_kind":"tcp"}`,
		`{"direction":"remote","bind_kind":"tcp","bind_addr":"0.0.0.0:1080","target_addr":"127.0.0.1:80"}`,
		`{"direction":"tun","bind_addr":"tun0","target_addr":"tun1"}`,
		`{"direction":"local","bind_kind":"tcp","bind_addr":"127.0.0.1:8080","target_kind":"tcp","target_addr":"10.0.0.5:80","tun":{"mode":"ethernet","local_unit":0,"remote_unit":0}}`,
	)
	for _, tc := range []struct {
		name      string
		dir       ports.ForwardDirection
		bk, tk    ports.ForwardEndpointKind
		bind, tgt string
	}{
		{"local/unix-unix", ports.ForwardLocal, ports.ForwardEndpointUnix, ports.ForwardEndpointUnix, "/tmp/local.sock", "/run/remote.sock"},
		{"local/tcp-unix", ports.ForwardLocal, ports.ForwardEndpointTCP, ports.ForwardEndpointUnix, "127.0.0.1:8080", "/run/remote.sock"},
		{"local/unix-tcp", ports.ForwardLocal, ports.ForwardEndpointUnix, ports.ForwardEndpointTCP, "/tmp/local.sock", "10.0.0.5:80"},
		{"remote/unix-unix", ports.ForwardRemote, ports.ForwardEndpointUnix, ports.ForwardEndpointUnix, "/run/remote.sock", "/tmp/local.sock"},
		{"remote/unix-tcp", ports.ForwardRemote, ports.ForwardEndpointUnix, ports.ForwardEndpointTCP, "/run/remote.sock", "127.0.0.1:3000"},
		{"remote/tcp-unix", ports.ForwardRemote, ports.ForwardEndpointTCP, ports.ForwardEndpointUnix, "0.0.0.0:9090", "/tmp/local.sock"},
	} {
		sp, sErr := ports.NewTypedForwardSpec(tc.dir, tc.bk, tc.bind, tc.tk, tc.tgt)
		if sErr != nil || sp.BindKind() != tc.bk || sp.TargetKind() != tc.tk || sp.IsReverseDynamic() {
			t.Fatalf("NewTypedForwardSpec(%s) 失败: (%v, %v)", tc.name, sp, sErr)
		}
		assertJSONRoundTrip(t, "ForwardSpec("+tc.name+")", sp)
	}
	fwdDyn, err := ports.NewForwardSpec(ports.ForwardDynamic, "127.0.0.1:1080", "")
	if err != nil || fwdDyn.BindKind() != ports.ForwardEndpointTCP || fwdDyn.TargetKind() != ports.ForwardEndpointInvalid || fwdDyn.IsReverseDynamic() {
		t.Fatalf("NewForwardSpec(dynamic) 失败: (%v, %v)", fwdDyn, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(dynamic)", fwdDyn)
	verifyForwardSpecCompatCodecs(t)
	tunP2P, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, ports.TUNUnitAny)
	fwdTUNP2P, err := ports.NewForwardTUNSpec(tunP2P)
	if err != nil || !fwdTUNP2P.TUN().IsSome() {
		t.Fatalf("NewForwardTUNSpec(p2p) 失败: (%v, %v)", fwdTUNP2P, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(tun/p2p)", fwdTUNP2P,
		`{"direction":"tun","bind_addr":"forged","tun":{"mode":"point_to_point","local_unit":0,"remote_unit":1}}`,
		`{"direction":"tun","bind_kind":"tcp","tun":{"mode":"point_to_point","local_unit":0,"remote_unit":1}}`,
	)
	tunEth, _ := ports.NewTUNSpec(ports.TUNModeEthernet, 2, 3)
	fwdTUNEth, err := ports.NewForwardTUNSpec(tunEth)
	if err != nil || fwdTUNEth.BindAddr() != "tap2" || fwdTUNEth.TargetAddr() != "tap3" {
		t.Fatalf("NewForwardTUNSpec(ethernet) 失败: (%v, %v)", fwdTUNEth, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(tun/ethernet)", fwdTUNEth)
	if _, err := ports.NewForwardSpec(ports.ForwardTUN, "tun0", "tun1"); err == nil {
		t.Fatal("NewForwardSpec(ForwardTUN) 必须失败关闭，强制使用 NewForwardTUNSpec")
	}

	mresp, _ := ports.NewMuxControlResponse(true, 12345, "running")
	assertJSONRoundTrip(t, "MuxControlResponse", mresp,
		`{"alive":false,"master_pid":123}`,
		`{"alive":true,"extra":1}`,
	)

	anc, _ := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 7, 99)
	assertJSONRoundTrip(t, "RemoteFileAnchor", anc,
		`{"file_type":"regular","has_dev_ino":false,"ino":1}`,
		`{"file_type":"regular","extra":1}`,
	)

	rp, _ := pathalg.ParseAbsRemotePath("/etc/app.conf")
	ts := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	rstat, _ := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: rp, Size: 512, Mode: 0o640, ModTime: ts, Anchor: anc,
	})
	assertJSONRoundTrip(t, "RemoteFileStat", rstat, `{"path":"/etc/app.conf","size":-1,"mode":416,"anchor":{"file_type":"regular"}}`)

	rn, _ := pathalg.ParseRemoteName("app.conf")
	rde, _ := ports.NewRemoteDirEntry(ports.RemoteDirEntrySpec{
		Name: rn, FileType: ports.RemoteFileRegular, Size: 512, Mode: 0o640, ModTime: ts,
	})
	assertJSONRoundTrip(t, "RemoteDirEntry", rde, `{"name":"app.conf","file_type":"regular","size":-1,"mode":416}`)

	rwsp, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{
		Perm: 0o600, ExpectedAnchor: algebraic.Some(anc), AtomicRename: true,
	})
	assertJSONRoundTrip(t, "RemoteWriteSpec", rwsp,
		`{"perm":0}`,
		`{"perm":384,"no_clobber":true,"expected_anchor":{"file_type":"regular"}}`,
	)

	rrsp, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: algebraic.Some(anc)})
	if err != nil {
		t.Fatalf("NewRemoteRenameSpec(anchor) 失败: %v", err)
	}
	assertJSONRoundTrip(t, "RemoteRenameSpec(anchor)", rrsp,
		`{"no_clobber":true,"expected_anchor":{"file_type":"regular"}}`,
		`{"extra":1}`,
	)
	rrNoClobber, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: true})
	if err != nil || !rrNoClobber.NoClobber() {
		t.Fatalf("NewRemoteRenameSpec(no_clobber) 失败: (%v, %v)", rrNoClobber, err)
	}
	assertJSONRoundTrip(t, "RemoteRenameSpec(no_clobber)", rrNoClobber)
}

func verifyForwardSpecCompatCodecs(t *testing.T) {
	t.Helper()
	fwdDynUnix, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, "/tmp/d.sock", ports.ForwardEndpointInvalid, "")
	if err != nil || fwdDynUnix.BindKind() != ports.ForwardEndpointUnix || fwdDynUnix.TargetKind() != ports.ForwardEndpointInvalid || fwdDynUnix.IsReverseDynamic() {
		t.Fatalf("NewTypedForwardSpec(dynamic/unix) 失败: (%v, %v)", fwdDynUnix, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(dynamic/unix)", fwdDynUnix)
	fwdRevDyn, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:1080", "")
	if err != nil || fwdRevDyn.BindKind() != ports.ForwardEndpointTCP || fwdRevDyn.TargetKind() != ports.ForwardEndpointInvalid || fwdRevDyn.TargetAddr() != "" || !fwdRevDyn.IsReverseDynamic() {
		t.Fatalf("NewForwardSpec(remote/reverse-dynamic) 失败: (%v, %v)", fwdRevDyn, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(remote/reverse-dynamic)", fwdRevDyn)
	fwdRevDynTyped, err := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointTCP, "0.0.0.0:1080", ports.ForwardEndpointInvalid, "")
	if err != nil || !fwdRevDynTyped.IsReverseDynamic() {
		t.Fatalf("NewTypedForwardSpec(remote/reverse-dynamic) 失败: (%v, %v)", fwdRevDynTyped, err)
	}
	assertJSONRoundTrip(t, "ForwardSpec(remote/reverse-dynamic-typed)", fwdRevDynTyped)
}

func TestAuditAndSystemJSONCodecs(t *testing.T) {
	pid, _ := ports.ParseProcessInstanceID("proc-01")
	tid, _ := security.ParseTraceID("trace-01")
	oid, _ := security.ParseOperationID("op-01")
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       "terminal_exec",
		Action:     "run",
		NodeID:     "web-01",
	})
	if err != nil {
		t.Fatalf("NewOperationBinding 失败: %v", err)
	}
	entry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   pid,
		TraceID:     tid,
		OperationID: oid,
		Phase:       ports.AuditPhaseFinalized,
		Outcome:     ports.AuditOutcomeSucceeded,
		Risk:        security.RiskModerate,
		Decision:    security.DecisionKindAllow,
		Binding:     binding,
		Timestamp:   time.Date(2026, 11, 25, 12, 30, 0, 0, time.UTC),
		Duration:    algebraic.Some(algebraic.FromStdDuration(250 * time.Millisecond)),
		Reason:      "completed cleanly",
	})
	if err != nil {
		t.Fatalf("NewAuditEntry 失败: %v", err)
	}
	rawAudit := assertJSONRoundTrip(t, "AuditEntry", entry,
		`{"process_id":"proc-01","trace_id":"trace-01","operation_id":"op-01","phase":"authorized","outcome":"succeeded"}`,
		`{"process_id":"`+pid.String()+`","trace_id":"`+tid.String()+`","operation_id":"`+oid.String()+`","phase":"finalized","outcome":"succeeded","risk":"moderate","binding":{"capability":"execute","tool":"ssh","action":"exec"},"timestamp":"2026-11-25T10:00:00Z"}`,
		`{"process_id":"`+pid.String()+`","trace_id":"`+tid.String()+`","operation_id":"`+oid.String()+`","phase":"finalized","outcome":"succeeded","risk":"moderate","decision":null,"binding":{"capability":"execute","tool":"ssh","action":"exec"},"timestamp":"2026-11-25T10:00:00Z"}`,
		`{"process_id":"`+pid.String()+`","trace_id":"`+tid.String()+`","operation_id":"`+oid.String()+`","phase":"authorized","outcome":"pending","risk":"safe","decision":"deny","binding":{"capability":"execute","tool":"ssh","action":"exec"},"timestamp":"2026-11-25T10:00:00Z"}`,
		`{"process_id":"`+pid.String()+`","trace_id":"`+tid.String()+`","operation_id":"`+oid.String()+`","phase":"denied","outcome":"denied","risk":"safe","decision":"allow","binding":{"capability":"execute","tool":"ssh","action":"exec"},"timestamp":"2026-11-25T10:00:00Z"}`,
	)
	canon, err := entry.CanonicalJSON()
	if err != nil || string(canon) != string(rawAudit) {
		t.Fatalf("CanonicalJSON 与 Deterministic Marshal 不一致: %v", err)
	}
	unkEntry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID: pid, TraceID: tid, OperationID: oid,
		Phase: ports.AuditPhaseFinalized, Outcome: ports.AuditOutcomeUnknown,
		Risk: security.RiskDangerous, Decision: security.DecisionKindNeedApproval,
		Binding: binding, Timestamp: time.Date(2026, 11, 25, 12, 31, 0, 0, time.UTC),
		Reason: "peer closed mid-write",
	})
	if err != nil {
		t.Fatalf("NewAuditEntry(outcome_unknown) 失败: %v", err)
	}
	assertJSONRoundTrip(t, "AuditEntry(outcome_unknown)", unkEntry)

	rep, _ := ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
		ScannedLocks: 3, LiveLocksSkipped: 1, DeadLocksClaimed: 2,
		AbortedOperations: []security.OperationID{oid},
	})
	assertJSONRoundTrip(t, "CrashReconcileReport", rep,
		`{"scanned_locks":1,"live_locks_skipped":2,"dead_locks_claimed":0}`,
		`{"scanned_locks":1,"live_locks_skipped":0,"dead_locks_claimed":0,"extra":1}`,
	)

	wd, _ := pathalg.ParseLocalDir("/tmp")
	pspec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: "/usr/bin/ssh", Args: []string{"-V"}, WorkDir: algebraic.Some(wd),
		Env:     map[string]string{"Z_KEY": "3", "A_KEY": "1", "M_KEY": "2"},
		Timeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec 失败: %v", err)
	}
	assertJSONRoundTrip(t, "ProcessSpec", pspec,
		`{"command":"/usr/bin/ssh","max_output_bytes":0}`,
		`{"command":"/usr/bin/ssh","max_output_bytes":1024,"extra":1}`,
	)
	// 验证未显式传 Deterministic(true) 选项调用 jsonv2.Marshal(pspec) 时，多键 Env 仍按字典序稳定编码。
	wantEnvOrder := `"env":{"A_KEY":"1","M_KEY":"2","Z_KEY":"3"}`
	for i := range 20 {
		plainRaw, mErr := jsonv2.Marshal(pspec)
		if mErr != nil || !strings.Contains(string(plainRaw), wantEnvOrder) {
			t.Fatalf("第 %d 次无选项 jsonv2.Marshal(ProcessSpec) 未保持确定性键序: err=%v raw=%s", i, mErr, plainRaw)
		}
	}
	if err := pspec.MarshalJSONTo(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("MarshalJSONTo(nil) 应返回 ErrInvalidArgument，实际: %v", err)
	}

	sreq, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "SSH", Prompt: "Password:", Subject: "web-01"})
	assertJSONRoundTrip(t, "SecretPromptRequest", sreq, `{"prompt":"Password:","extra":1}`)

	creq, _ := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Title: "Confirm", Message: "Trust host?", Subject: "web-01", Risk: security.RiskModerate})
	assertJSONRoundTrip(t, "ConfirmRequest", creq, `{"message":"Trust host?"}`, `{"message":"Trust host?","risk":"safe","extra":1}`)

	treq, _ := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Title: "OTP", Prompt: "Code:", Subject: "web-01"})
	assertJSONRoundTrip(t, "TextPromptRequest", treq, `{"prompt":"Code:","extra":1}`)

	dig := security.DigestBytes([]byte("envelope"))
	aresp, _ := ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "approved")
	assertJSONRoundTrip(t, "ApprovalDecisionResponse", aresp,
		`{"verdict":"allow"}`,
		`{"envelope_digest":"`+dig.String()+`"}`,
		`{"verdict":null,"envelope_digest":"`+dig.String()+`"}`,
		`{"verdict":"allow","envelope_digest":"`+dig.String()+`","extra":1}`,
	)
}

func TestInteractionPromptJSONCodecs(t *testing.T) {
	sreq, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "SSH", Prompt: "Password:", Subject: "web-01"})
	sRaw := assertJSONRoundTrip(t, "SecretPromptRequest(plain)", sreq,
		`{"prompt":"Password:","title_message":{}}`,
		`{"prompt":"Password:","body_message":{"id":"BAD"}}`,
	)
	if strings.Contains(string(sRaw), "title_message") || strings.Contains(string(sRaw), "body_message") || strings.Contains(string(sRaw), "allow_askpass") {
		t.Fatalf("无结构化消息且 AllowAskpass=false 时 SecretPromptRequest 应经 omitzero 省略对应字段: %s", sRaw)
	}
	sAsk, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "SSH", Prompt: "Password:", Subject: "web-01", AllowAskpass: true})
	if err != nil || !sAsk.AllowAskpass() || sAsk.Equal(sreq) {
		t.Fatalf("NewSecretPromptRequest(allow_askpass) 异常: (%+v, %v)", sAsk, err)
	}
	if rawAsk := assertJSONRoundTrip(t, "SecretPromptRequest(allow_askpass)", sAsk); !strings.Contains(string(rawAsk), `"allow_askpass":true`) {
		t.Fatalf("AllowAskpass=true 须编码 allow_askpass 字段: %s", rawAsk)
	}
	sTitleMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	sBodyMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "web-01"))
	sreqMsg, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: sTitleMsg.Canonical(), Prompt: sBodyMsg.Canonical(), Subject: "web-01",
		TitleMessage: algebraic.Some(sTitleMsg), BodyMessage: algebraic.Some(sBodyMsg),
	})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest(with msg) 失败: %v", err)
	}
	assertJSONRoundTrip(t, "SecretPromptRequest(with messages)", sreqMsg)

	creq, _ := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Title: "Confirm", Message: "Trust host?", Subject: "web-01", Risk: security.RiskModerate})
	cRaw := assertJSONRoundTrip(t, "ConfirmRequest(plain)", creq, `{"message":"Trust host?","risk":"safe","body_message":{}}`)
	if strings.Contains(string(cRaw), "title_message") || strings.Contains(string(cRaw), "body_message") || strings.Contains(string(cRaw), "allow_askpass") {
		t.Fatalf("无结构化消息且 AllowAskpass=false 时 ConfirmRequest 应经 omitzero 省略对应字段: %s", cRaw)
	}
	cAsk, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Title: "Confirm", Message: "Trust host?", Subject: "web-01", Risk: security.RiskModerate, AllowAskpass: true})
	if err != nil || !cAsk.AllowAskpass() || cAsk.Equal(creq) {
		t.Fatalf("NewConfirmRequest(allow_askpass) 异常: (%+v, %v)", cAsk, err)
	}
	if rawAsk := assertJSONRoundTrip(t, "ConfirmRequest(allow_askpass)", cAsk); !strings.Contains(string(rawAsk), `"allow_askpass":true`) {
		t.Fatalf("ConfirmRequest AllowAskpass=true 须编码 allow_askpass 字段: %s", rawAsk)
	}
	cTitleMsg := domi18n.NewMessage(domi18n.KeyInteractHostKeyTitle)
	cBodyMsg := domi18n.NewMessage(domi18n.KeyInteractHostKeyBody, domi18n.BoundStr("algorithm", "ssh-ed25519"), domi18n.BoundStr("fingerprint", "SHA256:test"), domi18n.BoundStr("endpoint", "192.0.2.10:22"))
	creqMsg, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title: cTitleMsg.Canonical(), Message: cBodyMsg.Canonical(), Subject: "192.0.2.10:22", Risk: security.RiskModerate,
		TitleMessage: algebraic.Some(cTitleMsg), BodyMessage: algebraic.Some(cBodyMsg),
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest(with msg) 失败: %v", err)
	}
	assertJSONRoundTrip(t, "ConfirmRequest(with messages)", creqMsg)

	treq, _ := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Title: "OTP", Prompt: "Code:", Subject: "web-01"})
	tRaw := assertJSONRoundTrip(t, "TextPromptRequest(plain)", treq, `{"prompt":"Code:","title_message":{"id":"INVALID"}}`)
	if strings.Contains(string(tRaw), "title_message") || strings.Contains(string(tRaw), "body_message") {
		t.Fatalf("无结构化消息时 TextPromptRequest 应经 omitzero 省略消息字段: %s", tRaw)
	}
	tTitleMsg := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
	tBodyMsg := domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
	treqMsg, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title: tTitleMsg.Canonical(), Prompt: tBodyMsg.Canonical(), Subject: "web-01", AllowEmpty: true,
		TitleMessage: algebraic.Some(tTitleMsg), BodyMessage: algebraic.Some(tBodyMsg),
	})
	if err != nil {
		t.Fatalf("NewTextPromptRequest(with msg) 失败: %v", err)
	}
	assertJSONRoundTrip(t, "TextPromptRequest(with messages)", treqMsg)
	assertAdversarialInteractionPromptJSONRejected(t)
}

func assertAdversarialInteractionPromptJSONRejected(t *testing.T) {
	t.Helper()
	longTitleLeaf := strings.Repeat("t", 140)
	longBodyLeaf := strings.Repeat("b", 530)

	// 1. 嵌套空 Fallback 子消息携带超长叶子参数（JSON 反序列化路径必须拒绝并返回 ErrInvalidArgument）。
	nestedTitleOverflow := `{"prompt":"Password:","title_message":{"id":"a.b","params":[{"key":"c","kind":"message","message":{"id":"c.d","params":[{"key":"x","kind":"string","str":"` + longTitleLeaf + `"}]}}]}}`
	nestedBodyOverflow := `{"prompt":"Code:","body_message":{"id":"a.b","params":[{"key":"c","kind":"message","message":{"id":"c.d","params":[{"key":"x","kind":"string","str":"` + longBodyLeaf + `"}]}}]}}`
	// 2. OSC 52 与 Bidi 覆写字符经 JSON 注入 TitleMessage/BodyMessage 模板或参数，必须拒绝。
	oscTitleJSON := `{"prompt":"Password:","title_message":{"id":"a.osc","fallback":"\u001b]52;c;YQ==\u0007ok"}}`
	bidiBodyJSON := `{"message":"Trust?","risk":"moderate","body_message":{"id":"a.bidi","fallback":"hello {x}","params":[{"key":"x","kind":"string","str":"bad\u202evalue"}]}}`

	for name, raw := range map[string]string{
		"secret_nested_title_overflow": nestedTitleOverflow,
		"secret_osc_title":             oscTitleJSON,
	} {
		var dst ports.SecretPromptRequest
		if err := jsonv2.Unmarshal([]byte(raw), &dst); !errors.Is(err, ports.ErrInvalidArgument) || dst.IsValid() {
			t.Fatalf("%s 应返回 ErrInvalidArgument 且保持零值，实际 err=%v valid=%v", name, err, dst.IsValid())
		}
	}
	var dstText ports.TextPromptRequest
	if err := jsonv2.Unmarshal([]byte(nestedBodyOverflow), &dstText); !errors.Is(err, ports.ErrInvalidArgument) || dstText.IsValid() {
		t.Fatalf("text_nested_body_overflow 应返回 ErrInvalidArgument 且保持零值，实际 err=%v valid=%v", err, dstText.IsValid())
	}
	var dstConf ports.ConfirmRequest
	if err := jsonv2.Unmarshal([]byte(bidiBodyJSON), &dstConf); !errors.Is(err, ports.ErrInvalidArgument) || dstConf.IsValid() {
		t.Fatalf("confirm_bidi_body 应返回 ErrInvalidArgument 且保持零值，实际 err=%v valid=%v", err, dstConf.IsValid())
	}
}

// TestDownstreamPortJSONCodecs 验证 Phase 2.5/3/4 新增端口值对象的 json/v2 编解码与不变量。
func TestDownstreamPortJSONCodecs(t *testing.T) {
	vstat, err := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked, KnownStores: []string{"file", "keychain", "file"}, Detail: "ready"})
	if err != nil || !vstat.IsUnlocked() || len(vstat.KnownStores()) != 2 {
		t.Fatalf("NewVaultStatus 失败: (%v, %v)", vstat, err)
	}
	assertJSONRoundTrip(t, "VaultStatus", vstat, `{"state":"invalid"}`, `{"state":"locked","extra":1}`)

	sum256 := sha256.Sum256([]byte("sshfp-key"))
	sshfp, err := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{Algorithm: 4, FingerprintType: 2, Digest: sum256[:], Authenticated: true})
	if err != nil || !sshfp.Authenticated() || sshfp.Algorithm() != 4 || sshfp.FingerprintType() != 2 {
		t.Fatalf("NewSSHFPRecord 失败: (%v, %v)", sshfp, err)
	}
	assertJSONRoundTrip(t, "SSHFPRecord", sshfp,
		`{"algorithm":4,"fingerprint_type":2,"digest_b64":"AQID"}`,
		`{"algorithm":4,"fingerprint_type":2,"digest_b64":"!!!","authenticated":true}`,
	)

	lid, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "devbox.local", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops"})
	if err != nil || !lid.IsValid() {
		t.Fatalf("NewLocalIdentityInfo 失败: (%v, %v)", lid, err)
	}
	tctx := lid.ApplyToTokenContext(option.TokenContext{})
	if tctx.LocalHost != "devbox.local" || tctx.LocalUser != "ops" || tctx.LocalUID != "1000" || tctx.HomeDir != "/home/ops" {
		t.Fatalf("ApplyToTokenContext 未正确写入字段: %+v", tctx)
	}
	assertJSONRoundTrip(t, "LocalIdentityInfo", lid, `{"local_host":"devbox","local_user":"ops"}`, `{"local_host":"devbox","local_user":"ops","home_dir":"/home/ops","extra":1}`)

	tspec, err := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, ports.TUNUnitAny)
	if err != nil || tspec.LocalUnit() != 0 || tspec.RemoteUnit() != ports.TUNUnitAny {
		t.Fatalf("NewTUNSpec 失败: (%v, %v)", tspec, err)
	}
	assertJSONRoundTrip(t, "TUNSpec", tspec, `{"mode":"point_to_point","local_unit":0}`, `{"mode":"point_to_point","local_unit":9999,"remote_unit":0}`)

	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "systemctl reload nginx",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan 失败: %v", err)
	}
	u, _ := option.ParseUsername("root")
	preq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: cmd, TargetUser: algebraic.Some(u),
		NonInteractive: true, Timeout: algebraic.Some(algebraic.FromStdDuration(10 * time.Second)),
	})
	if err != nil || !preq.NonInteractive() || !preq.PromptPattern().IsNone() {
		t.Fatalf("NewPrivilegeRequest 失败: (%v, %v)", preq, err)
	}
	verifyPrivilegeRequestPromptPatternCodecs(t, cmd, preq)

	sprob, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash,
		OSFamily: "linux", ProbeStage: 1, RawBanner: "GNU bash 5.2",
	})
	if err != nil || !sprob.LaunchProfile().IsValid() || sprob.ProbeStage() != 1 {
		t.Fatalf("NewShellProbeResult 失败: (%v, %v)", sprob, err)
	}
	assertJSONRoundTrip(t, "ShellProbeResult", sprob,
		`{"dialect":"posix","interpreter":"cmd","probe_stage":1}`,
		`{"dialect":"posix","interpreter":"bash","probe_stage":3}`,
	)

	verifyForwardBindOptionsContract(t)
}

func assertForwardBindOptionsRoundTrip(t *testing.T, name string, val ports.ForwardBindOptions) []byte {
	t.Helper()
	raw1, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("%s Marshal 失败: %v", name, err)
	}
	raw2, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil || string(raw1) != string(raw2) {
		t.Fatalf("%s Deterministic(true) 编码非确定性: %s vs %s", name, raw1, raw2)
	}
	var got ports.ForwardBindOptions
	if err := jsonv2.Unmarshal(raw1, &got); err != nil {
		t.Fatalf("%s Unmarshal 失败 (raw=%s): %v", name, raw1, err)
	}
	if !got.IsValid() || !got.Equal(val) {
		t.Fatalf("%s 往返结果不一致: got=%+v want=%+v (raw=%s)", name, got, val, raw1)
	}
	return raw1
}

func verifyForwardBindOptionsContract(t *testing.T) {
	t.Helper()
	var zeroOpts ports.ForwardBindOptions
	if zeroOpts.IsValid() || !zeroOpts.IsZero() || zeroOpts.GatewayPorts() != option.GatewayPortsUnset ||
		zeroOpts.AddressFamily() != option.AddressFamilyUnset ||
		zeroOpts.StreamLocalBindUnlink().IsSome() || zeroOpts.StreamLocalBindMask().IsSome() {
		t.Fatalf("零值 ForwardBindOptions 必须 fail-closed 无效: %+v", zeroOpts)
	}
	if _, err := jsonv2.Marshal(zeroOpts, jsonv2.Deterministic(true)); err == nil {
		t.Fatal("零值 ForwardBindOptions Marshal 必须失败关闭")
	}
	defOpts := ports.DefaultForwardBindOptions()
	if !defOpts.IsValid() || defOpts.IsZero() || defOpts.GatewayPorts() != option.GatewayPortsUnset ||
		defOpts.AddressFamily() != option.AddressFamilyUnset ||
		defOpts.StreamLocalBindUnlink().IsSome() || defOpts.StreamLocalBindMask().IsSome() {
		t.Fatalf("DefaultForwardBindOptions 须保持全维度不覆写(GatewayPortsUnset/AddressFamilyUnset/None/None): %+v", defOpts)
	}
	unsetOpts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{})
	if err != nil || !unsetOpts.Equal(defOpts) || unsetOpts.GatewayPorts() != option.GatewayPortsUnset {
		t.Fatalf("NewForwardBindOptions(空规格) 须保留 GatewayPortsUnset 并等价默认: (%+v, %v)", unsetOpts, err)
	}
	verifyForwardBindOptionsOverridesAndJSON(t, defOpts)
}

func verifyForwardBindOptionsOverridesAndJSON(t *testing.T, defOpts ports.ForwardBindOptions) {
	t.Helper()
	explicitNo, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	if err != nil || !explicitNo.IsValid() || explicitNo.GatewayPorts() != option.GatewayPortsNo || explicitNo.Equal(defOpts) {
		t.Fatalf("显式 GatewayPortsNo 须有效且区分于默认 Unset: (%+v, %v)", explicitNo, err)
	}
	explicitYes, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	if err != nil || !explicitYes.IsValid() || explicitYes.GatewayPorts() != option.GatewayPortsYes {
		t.Fatalf("显式 GatewayPortsYes 失败: (%+v, %v)", explicitYes, err)
	}
	unlinkOnly, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{StreamLocalBindUnlink: algebraic.Some(true)})
	if err != nil || !unlinkOnly.IsValid() || unlinkOnly.GatewayPorts() != option.GatewayPortsUnset || !unlinkOnly.StreamLocalBindUnlink().OrElse(false) {
		t.Fatalf("仅覆写 StreamLocalBindUnlink 须保留 GatewayPortsUnset: (%+v, %v)", unlinkOnly, err)
	}
	mask0117, err := option.NewStreamLocalBindMask(0o117)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask(0117): %v", err)
	}
	customOpts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsClientSpecified,
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(mask0117),
		AddressFamily:         option.AddressFamilyInet,
	})
	var zeroMask option.StreamLocalBindMask
	if err != nil || !customOpts.IsValid() || customOpts.GatewayPorts() != option.GatewayPortsClientSpecified ||
		!customOpts.StreamLocalBindUnlink().OrElse(false) || !customOpts.StreamLocalBindMask().OrElse(zeroMask).Equal(mask0117) ||
		customOpts.AddressFamily() != option.AddressFamilyInet {
		t.Fatalf("NewForwardBindOptions(custom) 失败: (%+v, %v)", customOpts, err)
	}
	afOnly, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet6})
	if err != nil || !afOnly.IsValid() || afOnly.AddressFamily() != option.AddressFamilyInet6 || afOnly.Equal(defOpts) {
		t.Fatalf("仅覆写 AddressFamily 须有效且区分于默认 Unset: (%+v, %v)", afOnly, err)
	}
	if rawDef := assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(default/unset)", defOpts); string(rawDef) != `{}` {
		t.Fatalf("DefaultForwardBindOptions JSON 应省略未设字段为 {}，实际: %s", rawDef)
	}
	assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(no)", explicitNo)
	assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(yes)", explicitYes)
	assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(unlink_only)", unlinkOnly)
	assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(af_only)", afOnly)
	assertForwardBindOptionsRoundTrip(t, "ForwardBindOptions(custom)", customOpts)
	verifyForwardBindOptionsRejections(t)
}

func verifyForwardBindOptionsRejections(t *testing.T) {
	t.Helper()
	for _, raw := range []string{
		`null`,
		`{"gateway_ports":"bogus"}`,
		`{"gateway_ports":""}`,
		`{"gateway_ports":"unset"}`,
		`{"gateway_ports":1}`,
		`{"address_family":"bogus"}`,
		`{"address_family":""}`,
		`{"address_family":"unset"}`,
		`{"stream_local_bind_mask":"0777"}`,
		`{"gateway_ports":"no","extra":1}`,
	} {
		var dst ports.ForwardBindOptions
		if uErr := jsonv2.Unmarshal([]byte(raw), &dst); uErr == nil || dst.IsValid() {
			t.Fatalf("ForwardBindOptions 应拒绝非法 JSON %s，实际 err=%v valid=%v", raw, uErr, dst.IsValid())
		}
	}
	mask0777, err := option.NewStreamLocalBindMask(0o777)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask(0777): %v", err)
	}
	var zeroMask option.StreamLocalBindMask
	badSpecs := []ports.ForwardBindOptionsSpec{
		{GatewayPorts: option.GatewayPortsMode(99)},
		{AddressFamily: option.AddressFamily(99)},
		{StreamLocalBindMask: algebraic.Some(zeroMask)},
		{StreamLocalBindMask: algebraic.Some(mask0777)},
	}
	for i, sp := range badSpecs {
		if _, bErr := ports.NewForwardBindOptions(sp); !errors.Is(bErr, ports.ErrInvalidArgument) {
			t.Fatalf("非法 ForwardBindOptionsSpec #%d 须返回 ErrInvalidArgument，实际 %v", i, bErr)
		}
	}
}

func verifyPrivilegeRequestPromptPatternCodecs(t *testing.T, cmd execution.CommandPlan, baseSudo ports.PrivilegeRequest) {
	t.Helper()
	rawSudo := assertJSONRoundTrip(t, "PrivilegeRequest(sudo)", baseSudo,
		`{"method":"invalid"}`,
		`{"method":"sudo","extra":1}`,
		`{"method":"sudo","command":{"kind":"command","profile":{"interpreter":"server","login":"inherit"},"command":"id"},"prompt_pattern":"[Pp]assword:"}`,
		`{"method":"su","command":{"kind":"command","profile":{"interpreter":"server","login":"inherit"},"command":"id"},"prompt_pattern":""}`,
		`{"method":"su","command":{"kind":"command","profile":{"interpreter":"server","login":"inherit"},"command":"id"},"prompt_pattern":"[unclosed"}`,
	)
	if strings.Contains(string(rawSudo), "prompt_pattern") {
		t.Fatalf("未设置 PromptPattern 时须经 omitzero 省略: %s", rawSudo)
	}
	for _, meth := range []ports.PrivilegeMethod{ports.PrivilegeMethodSu, ports.PrivilegeMethodDoas} {
		preqPat, pErr := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method: meth, Command: cmd, PromptPattern: algebraic.Some(`(?i)password:\s*$`),
		})
		if pErr != nil {
			t.Fatalf("NewPrivilegeRequest(%s+prompt_pattern) 失败: %v", meth, pErr)
		}
		if pat, ok := preqPat.PromptPattern().Get(); !ok || pat != `(?i)password:\s*$` || preqPat.Equal(baseSudo) {
			t.Fatalf("PromptPattern 构造或 Equal 异常: pat=%q ok=%v", pat, ok)
		}
		assertJSONRoundTrip(t, "PrivilegeRequest("+meth.String()+"+prompt_pattern)", preqPat)
	}
	badSpecs := []ports.PrivilegeRequestSpec{
		{Method: ports.PrivilegeMethodSudo, Command: cmd, PromptPattern: algebraic.Some(`password:`)},
		{Method: ports.PrivilegeMethodSu, Command: cmd, PromptPattern: algebraic.Some(strings.Repeat("a", 257))},
		{Method: ports.PrivilegeMethodDoas, Command: cmd, PromptPattern: algebraic.Some("pass\nword:")},
	}
	for i, sp := range badSpecs {
		if _, bErr := ports.NewPrivilegeRequest(sp); !errors.Is(bErr, ports.ErrInvalidArgument) {
			t.Fatalf("bad PromptPattern spec #%d 必须返回 ErrInvalidArgument: %v", i, bErr)
		}
	}
}

func TestEmptySliceNilNormalization(t *testing.T) {
	vs, err := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked, KnownStores: []string{}})
	if err != nil || vs.KnownStores() != nil {
		t.Fatalf("NewVaultStatus 空切片须归一化为 nil: err=%v got=%#v", err, vs.KnownStores())
	}
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte("empty-slice-norm")))
	pk, _ := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{Algorithm: "ssh-ed25519", Fingerprint: fp, WireBlob: []byte{1, 2, 3}})
	htc, err := ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
		Status: ports.HostTrustTrusted, Endpoint: ep, Presented: pk, ExpectedFingerprints: []inventory.KeyFingerprint{},
	})
	if err != nil || htc.ExpectedFingerprints() != nil {
		t.Fatalf("NewHostTrustCheck 空切片须归一化为 nil: err=%v got=%#v", err, htc.ExpectedFingerprints())
	}
	ps, err := ports.NewProcessSpec(ports.ProcessSpecInput{Command: "echo", Args: []string{}})
	if err != nil || ps.Args() != nil {
		t.Fatalf("NewProcessSpec 空 Args 须归一化为 nil: err=%v got=%#v", err, ps.Args())
	}
	pr, err := ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(0), Stdout: []byte{}, Stderr: []byte{},
	})
	if err != nil || pr.Stdout() != nil || pr.Stderr() != nil {
		t.Fatalf("NewProcessResult 空输出须归一化为 nil: err=%v stdout=%#v stderr=%#v", err, pr.Stdout(), pr.Stderr())
	}
}
