package ports_test

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type singleUnwrapper interface {
	error
	Unwrap() error
}

func TestCompileTimeInterfaceContracts(t *testing.T) {
	var (
		rev    ports.Revision
		dur    ports.DurabilityOutcome
		fiopts ports.FileImportOptions
		lm     ports.LockMode
		lim    ports.ReadLimits
		pk     ports.PublicKeyInfo
		hts    ports.HostTrustStatus
		htc    ports.HostTrustCheck
		pty    ports.PTYRequest
		fdir   ports.ForwardDirection
		fend   ports.ForwardEndpointKind
		fspec  ports.ForwardSpec
		mact   ports.MuxControlAction
		mresp  ports.MuxControlResponse
		rft    ports.RemoteFileType
		ranc   ports.RemoteFileAnchor
		rstat  ports.RemoteFileStat
		rde    ports.RemoteDirEntry
		rwsp   ports.RemoteWriteSpec
		rrsp   ports.RemoteRenameSpec
		jgs    ports.JournalGenerationSnapshot
		pid    ports.ProcessInstanceID
		aph    ports.AuditPhase
		aout   ports.AuditOutcome
		aent   ports.AuditEntry
		crep   ports.CrashReconcileReport
		pspec  ports.ProcessSpec
		tsize  ports.TerminalSize
		sreq   ports.SecretPromptRequest
		creq   ports.ConfirmRequest
		treq   ports.TextPromptRequest
		aresp  ports.ApprovalDecisionResponse
		vst    ports.VaultState
		vstat  ports.VaultStatus
		sshfp  ports.SSHFPRecord
		lid    ports.LocalIdentityInfo
		tmode  ports.TUNMode
		tspec  ports.TUNSpec
		fbopts ports.ForwardBindOptions
		pmeth  ports.PrivilegeMethod
		preq   ports.PrivilegeRequest
		sprob  ports.ShellProbeResult
		drec   ports.DiagnosticRecord
		mci    ports.MuxConnInfo
		afwd   ports.ActiveForwardSnapshot
		ach    ports.ActiveChannelSnapshot
		ent    ports.Entropy
		apwe   *ports.AuditPostWriteError
	)
	var (
		_ ports.DNSResolverPort
		_ ports.DiagnosticSink
		_ ports.SuspendableTerminalHandle
		_ ports.NativeTTYFDProvider
		_ ports.FileFormatImporter
		_ ports.SecretPromptCapable
		_ ports.SubsystemRemoteSession
		_ ports.MuxInspectPort
		_ ports.ActiveChannelSnapshotProvider
	)
	var (
		_ io.Reader                = ent
		_ singleUnwrapper          = apwe
		_ encoding.TextAppender    = rev
		_ encoding.TextMarshaler   = rev
		_ encoding.TextUnmarshaler = &rev
		_ encoding.TextAppender    = lm
		_ encoding.TextMarshaler   = lm
		_ encoding.TextUnmarshaler = &lm
		_ encoding.TextAppender    = hts
		_ encoding.TextMarshaler   = hts
		_ encoding.TextUnmarshaler = &hts
		_ encoding.TextAppender    = fdir
		_ encoding.TextMarshaler   = fdir
		_ encoding.TextUnmarshaler = &fdir
		_ encoding.TextAppender    = fend
		_ encoding.TextMarshaler   = fend
		_ encoding.TextUnmarshaler = &fend
		_ encoding.TextAppender    = mact
		_ encoding.TextMarshaler   = mact
		_ encoding.TextUnmarshaler = &mact
		_ encoding.TextAppender    = rft
		_ encoding.TextMarshaler   = rft
		_ encoding.TextUnmarshaler = &rft
		_ encoding.TextAppender    = pid
		_ encoding.TextMarshaler   = pid
		_ encoding.TextUnmarshaler = &pid
		_ encoding.TextAppender    = aph
		_ encoding.TextMarshaler   = aph
		_ encoding.TextUnmarshaler = &aph
		_ encoding.TextAppender    = aout
		_ encoding.TextMarshaler   = aout
		_ encoding.TextUnmarshaler = &aout
		_ encoding.TextAppender    = vst
		_ encoding.TextMarshaler   = vst
		_ encoding.TextUnmarshaler = &vst
		_ encoding.TextAppender    = tmode
		_ encoding.TextMarshaler   = tmode
		_ encoding.TextUnmarshaler = &tmode
		_ encoding.TextAppender    = pmeth
		_ encoding.TextMarshaler   = pmeth
		_ encoding.TextUnmarshaler = &pmeth
		_ jsonv2.MarshalerTo       = dur
		_ jsonv2.UnmarshalerFrom   = &dur
		_ jsonv2.MarshalerTo       = fiopts
		_ jsonv2.UnmarshalerFrom   = &fiopts
		_ jsonv2.MarshalerTo       = lim
		_ jsonv2.UnmarshalerFrom   = &lim
		_ jsonv2.MarshalerTo       = pk
		_ jsonv2.UnmarshalerFrom   = &pk
		_ jsonv2.MarshalerTo       = htc
		_ jsonv2.UnmarshalerFrom   = &htc
		_ jsonv2.MarshalerTo       = pty
		_ jsonv2.UnmarshalerFrom   = &pty
		_ jsonv2.MarshalerTo       = fspec
		_ jsonv2.UnmarshalerFrom   = &fspec
		_ jsonv2.MarshalerTo       = mresp
		_ jsonv2.UnmarshalerFrom   = &mresp
		_ jsonv2.MarshalerTo       = ranc
		_ jsonv2.UnmarshalerFrom   = &ranc
		_ jsonv2.MarshalerTo       = rstat
		_ jsonv2.UnmarshalerFrom   = &rstat
		_ jsonv2.MarshalerTo       = rde
		_ jsonv2.UnmarshalerFrom   = &rde
		_ jsonv2.MarshalerTo       = rwsp
		_ jsonv2.UnmarshalerFrom   = &rwsp
		_ jsonv2.MarshalerTo       = rrsp
		_ jsonv2.UnmarshalerFrom   = &rrsp
		_ jsonv2.MarshalerTo       = aent
		_                          = jgs.IsValid()
		_ jsonv2.UnmarshalerFrom   = &aent
		_ jsonv2.MarshalerTo       = crep
		_ jsonv2.UnmarshalerFrom   = &crep
		_ jsonv2.MarshalerTo       = pspec
		_ jsonv2.UnmarshalerFrom   = &pspec
		_ jsonv2.MarshalerTo       = tsize
		_ jsonv2.UnmarshalerFrom   = &tsize
		_ jsonv2.MarshalerTo       = sreq
		_ jsonv2.UnmarshalerFrom   = &sreq
		_ jsonv2.MarshalerTo       = creq
		_ jsonv2.UnmarshalerFrom   = &creq
		_ jsonv2.MarshalerTo       = treq
		_ jsonv2.UnmarshalerFrom   = &treq
		_ jsonv2.MarshalerTo       = aresp
		_ jsonv2.UnmarshalerFrom   = &aresp
		_ jsonv2.MarshalerTo       = vstat
		_ jsonv2.UnmarshalerFrom   = &vstat
		_ jsonv2.MarshalerTo       = sshfp
		_ jsonv2.UnmarshalerFrom   = &sshfp
		_ jsonv2.MarshalerTo       = lid
		_ jsonv2.UnmarshalerFrom   = &lid
		_ jsonv2.MarshalerTo       = tspec
		_ jsonv2.UnmarshalerFrom   = &tspec
		_ jsonv2.MarshalerTo       = fbopts
		_ jsonv2.UnmarshalerFrom   = &fbopts
		_ jsonv2.MarshalerTo       = preq
		_ jsonv2.UnmarshalerFrom   = &preq
		_ jsonv2.MarshalerTo       = sprob
		_ jsonv2.UnmarshalerFrom   = &sprob
		_ jsonv2.MarshalerTo       = drec
		_ jsonv2.UnmarshalerFrom   = &drec
		_ jsonv2.MarshalerTo       = mci
		_ jsonv2.UnmarshalerFrom   = &mci
		_ jsonv2.MarshalerTo       = afwd
		_ jsonv2.UnmarshalerFrom   = &afwd
		_ jsonv2.MarshalerTo       = ach
		_ jsonv2.UnmarshalerFrom   = &ach
	)
}

func assertZeroInvalid[T interface{ IsValid() bool }](t *testing.T, name string, zero T) {
	t.Helper()
	if zero.IsValid() {
		t.Errorf("零值 %s.IsValid() 必须返回 false", name)
	}
}

func assertZeroEqFalse[T interface {
	IsValid() bool
	Equal(T) bool
}](t *testing.T, name string, zero T) {
	t.Helper()
	if zero.IsValid() || zero.Equal(zero) {
		t.Errorf("零值 %s 未满足失败关闭与 Equal==false 不变量", name)
	}
}

func TestZeroValuesFailClosed(t *testing.T) {
	var (
		rev    ports.Revision
		snap   ports.InventorySnapshot
		dur    ports.DurabilityOutcome
		fiopts ports.FileImportOptions
		lm     ports.LockMode
		lim    ports.ReadLimits
		fi     ports.LocalFileInfo
		de     ports.LocalDirEntry
		pk     ports.PublicKeyInfo
		sig    ports.Signature
		hts    ports.HostTrustStatus
		htr    ports.HostTrustRequest
		htc    ports.HostTrustCheck
		pty    ports.PTYRequest
		fdir   ports.ForwardDirection
		fend   ports.ForwardEndpointKind
		fspec  ports.ForwardSpec
		mact   ports.MuxControlAction
		mreq   ports.MuxControlRequest
		mresp  ports.MuxControlResponse
		rft    ports.RemoteFileType
		ranc   ports.RemoteFileAnchor
		rstat  ports.RemoteFileStat
		rde    ports.RemoteDirEntry
		rwsp   ports.RemoteWriteSpec
		rrsp   ports.RemoteRenameSpec
		jgs    ports.JournalGenerationSnapshot
		pid    ports.ProcessInstanceID
		aph    ports.AuditPhase
		aout   ports.AuditOutcome
		aent   ports.AuditEntry
		crep   ports.CrashReconcileReport
		pspec  ports.ProcessSpec
		pres   ports.ProcessResult
		tsize  ports.TerminalSize
		sreq   ports.SecretPromptRequest
		creq   ports.ConfirmRequest
		treq   ports.TextPromptRequest
		aresp  ports.ApprovalDecisionResponse
		vst    ports.VaultState
		vstat  ports.VaultStatus
		sshfp  ports.SSHFPRecord
		lid    ports.LocalIdentityInfo
		tmode  ports.TUNMode
		tspec  ports.TUNSpec
		fbopts ports.ForwardBindOptions
		pmeth  ports.PrivilegeMethod
		preq   ports.PrivilegeRequest
		sprob  ports.ShellProbeResult
		drec   ports.DiagnosticRecord
		mci    ports.MuxConnInfo
		afwd   ports.ActiveForwardSnapshot
		ach    ports.ActiveChannelSnapshot
	)
	assertZeroEqFalse(t, "Revision", rev)
	assertZeroInvalid(t, "InventorySnapshot", snap)
	assertZeroEqFalse(t, "DurabilityOutcome", dur)
	assertZeroEqFalse(t, "FileImportOptions", fiopts)
	assertZeroInvalid(t, "LockMode", lm)
	assertZeroEqFalse(t, "ReadLimits", lim)
	assertZeroEqFalse(t, "LocalFileInfo", fi)
	assertZeroEqFalse(t, "LocalDirEntry", de)
	assertZeroEqFalse(t, "PublicKeyInfo", pk)
	assertZeroEqFalse(t, "Signature", sig)
	assertZeroInvalid(t, "HostTrustStatus", hts)
	assertZeroInvalid(t, "HostTrustRequest", htr)
	assertZeroEqFalse(t, "HostTrustCheck", htc)
	assertZeroEqFalse(t, "PTYRequest", pty)
	assertZeroInvalid(t, "ForwardDirection", fdir)
	assertZeroInvalid(t, "ForwardEndpointKind", fend)
	assertZeroEqFalse(t, "ForwardSpec", fspec)
	assertZeroInvalid(t, "MuxControlAction", mact)
	assertZeroInvalid(t, "MuxControlRequest", mreq)
	assertZeroEqFalse(t, "MuxControlResponse", mresp)
	assertZeroInvalid(t, "RemoteFileType", rft)
	assertZeroEqFalse(t, "RemoteFileAnchor", ranc)
	assertZeroEqFalse(t, "RemoteFileStat", rstat)
	assertZeroEqFalse(t, "RemoteDirEntry", rde)
	assertZeroEqFalse(t, "RemoteWriteSpec", rwsp)
	assertZeroEqFalse(t, "RemoteRenameSpec", rrsp)
	assertZeroEqFalse(t, "JournalGenerationSnapshot", jgs)
	assertZeroEqFalse(t, "ProcessInstanceID", pid)
	assertZeroInvalid(t, "AuditPhase", aph)
	assertZeroInvalid(t, "AuditOutcome", aout)
	assertZeroEqFalse(t, "AuditEntry", aent)
	assertZeroEqFalse(t, "CrashReconcileReport", crep)
	assertZeroEqFalse(t, "ProcessSpec", pspec)
	assertZeroEqFalse(t, "ProcessResult", pres)
	assertZeroEqFalse(t, "TerminalSize", tsize)
	assertZeroEqFalse(t, "SecretPromptRequest", sreq)
	assertZeroEqFalse(t, "ConfirmRequest", creq)
	assertZeroEqFalse(t, "TextPromptRequest", treq)
	assertZeroEqFalse(t, "ApprovalDecisionResponse", aresp)
	assertZeroInvalid(t, "VaultState", vst)
	assertZeroEqFalse(t, "VaultStatus", vstat)
	assertZeroEqFalse(t, "SSHFPRecord", sshfp)
	assertZeroEqFalse(t, "LocalIdentityInfo", lid)
	assertZeroInvalid(t, "TUNMode", tmode)
	assertZeroEqFalse(t, "TUNSpec", tspec)
	assertZeroEqFalse(t, "ForwardBindOptions", fbopts)
	assertZeroInvalid(t, "PrivilegeMethod", pmeth)
	assertZeroEqFalse(t, "PrivilegeRequest", preq)
	assertZeroEqFalse(t, "ShellProbeResult", sprob)
	assertZeroEqFalse(t, "DiagnosticRecord", drec)
	assertZeroEqFalse(t, "MuxConnInfo", mci)
	assertZeroEqFalse(t, "ActiveForwardSnapshot", afwd)
	assertZeroEqFalse(t, "ActiveChannelSnapshot", ach)
	if dur.Applied() || dur.Durable() || htc.IsTrusted() || mresp.Alive() ||
		ranc.Matches(ranc) || pres.Succeeded() || creq.Risk() != security.RiskUnknown ||
		aresp.Approved() || aresp.Verdict() != security.VerdictDeny ||
		vstat.IsUnlocked() || sshfp.Authenticated() || preq.NonInteractive() || !preq.PromptPattern().IsNone() ||
		sprob.LaunchProfile().IsValid() || !jgs.Corrupt() || jgs.Err() == nil || jgs.Generation() != 0 ||
		sreq.AllowAskpass() || creq.AllowAskpass() || fspec.IsReverseDynamic() ||
		afwd.IsReverseDynamic() || ach.ActiveForwardConns() != 0 || ach.Forwards() != nil ||
		drec.Level() != 0 || mci.MasterPID() != 0 || fiopts.FollowIncludes() || fiopts.SyncSourceKey() != "" {
		t.Fatal("零值安全谓词必须严格失败关闭")
	}
}

func TestDurabilityAndAnchorInvariants(t *testing.T) {
	rev, err := ports.ParseRevision("rev-001")
	if err != nil {
		t.Fatalf("ParseRevision 失败: %v", err)
	}
	committed, err := ports.NewDurabilityCommitted(rev)
	if err != nil || !committed.Applied() || !committed.Durable() || committed.Status() != fsm.DurabilityCommitted {
		t.Fatalf("Committed 构造异常: (%v, %v)", committed, err)
	}
	appliedOnly, err := ports.NewDurabilityAppliedNotDurable(algebraic.Some(rev), "fsync failed")
	if err != nil || !appliedOnly.Applied() || appliedOnly.Durable() || appliedOnly.Status() != fsm.DurabilityAppliedNotDurable {
		t.Fatalf("AppliedNotDurable 构造异常: (%v, %v)", appliedOnly, err)
	}
	notApplied, err := ports.NewDurabilityNotApplied("cas conflict")
	if err != nil || notApplied.Applied() || notApplied.Durable() || notApplied.Status() != fsm.DurabilityNotApplied {
		t.Fatalf("NotApplied 构造异常: (%v, %v)", notApplied, err)
	}
	unknown, err := ports.NewDurabilityOutcomeUnknown("io timeout")
	if err != nil || unknown.Applied() || unknown.Durable() || unknown.Status() != fsm.DurabilityOutcomeUnknown {
		t.Fatalf("OutcomeUnknown 构造异常: (%v, %v)", unknown, err)
	}

	a1, err := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 10, 200)
	if err != nil {
		t.Fatalf("NewRemoteFileAnchor 失败: %v", err)
	}
	aSame, _ := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 10, 200)
	aDiffIno, _ := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 10, 201)
	aNoIno, _ := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, false, 0, 0)
	aDir, _ := ports.NewRemoteFileAnchor(ports.RemoteFileDir, true, 10, 200)
	if !a1.Matches(aSame) || a1.Matches(aDiffIno) || a1.Matches(aNoIno) || a1.Matches(aDir) {
		t.Fatal("RemoteFileAnchor.Matches 未严格校验类型与 (dev, ino)")
	}
	if !aNoIno.Matches(a1) || aNoIno.Matches(aDir) {
		t.Fatal("无 (dev, ino) 的类型锚点应仅放行同类型对象")
	}
}

func TestProcessInstanceIDAndAuditPostWriteError(t *testing.T) {
	pid, err := ports.NewProcessInstanceIDFrom(bytes.NewReader([]byte("0123456789abcdef")))
	if err != nil || !pid.IsValid() {
		t.Fatalf("NewProcessInstanceIDFrom 失败: (%v, %v)", pid, err)
	}
	lockName, err := pid.LockFileName()
	if err != nil || !lockName.IsValid() || lockName.String() != pid.String()+".lock" {
		t.Fatalf("LockFileName 异常: (%v, %v)", lockName, err)
	}
	if _, err := ports.NewProcessInstanceIDFrom(nil); !errors.Is(err, ports.ErrInvalidProcessInstanceID) {
		t.Fatalf("nil entropy 应返回 ErrInvalidProcessInstanceID，实际: %v", err)
	}
	if _, err := ports.NewProcessInstanceIDFrom(bytes.NewReader([]byte("short"))); !errors.Is(err, ports.ErrEntropyShortRead) || !errors.Is(err, ports.ErrInvalidProcessInstanceID) {
		t.Fatalf("短读熵源应同时匹配 ErrEntropyShortRead 与 ErrInvalidProcessInstanceID，实际: %v", err)
	}
	if _, err := ports.NewProcessInstanceIDFrom(bytes.NewReader(make([]byte, 16))); !errors.Is(err, ports.ErrInvalidProcessInstanceID) {
		t.Fatalf("全零 16 字节熵源必须拒绝，实际: %v", err)
	}
	if _, err := ports.ParseProcessInstanceID("CON"); !errors.Is(err, ports.ErrInvalidProcessInstanceID) {
		t.Fatalf("Windows 保留设备名 CON 必须拒绝，实际: %v", err)
	}
}

func TestAuditPostWriteErrorContract(t *testing.T) {
	opID, err := security.ParseOperationID("op-audit-postwrite-1")
	if err != nil {
		t.Fatalf("ParseOperationID 失败: %v", err)
	}
	diskFull := errors.New("ENOSPC")
	pwErr, err := ports.NewAuditPostWriteError(opID, diskFull)
	if err != nil || !pwErr.IsValid() || !pwErr.OperationID().Equal(opID) || !errors.Is(pwErr.Unwrap(), diskFull) {
		t.Fatalf("NewAuditPostWriteError 异常: (%v, %v)", pwErr, err)
	}
	if !strings.Contains(pwErr.Error(), opID.String()) || !strings.Contains(pwErr.Error(), "ENOSPC") {
		t.Fatalf("AuditPostWriteError.Error() 缺少 opID 或根因: %s", pwErr.Error())
	}
	if !errors.Is(pwErr, ports.ErrAuditPostWrite) || !errors.Is(pwErr, diskFull) {
		t.Fatalf("AuditPostWriteError 必须同时匹配 ErrAuditPostWrite 与底层根因: %v", pwErr)
	}
	if got, ok := errors.AsType[*ports.AuditPostWriteError](pwErr); !ok || !got.OperationID().Equal(opID) {
		t.Fatalf("errors.AsType[*ports.AuditPostWriteError] 失败")
	}
	var _ domi18n.LocalizableNode = pwErr
	if id, ok := domi18n.ErrorID(pwErr); !ok || id != domi18n.KeyPortsAuditPostWriteOp {
		t.Fatalf("AuditPostWriteError ErrorID = (%q, %v), want %q", id, ok, domi18n.KeyPortsAuditPostWriteOp)
	}
	if want := "ports: audit post-write failed (op=" + opID.String() + "): ENOSPC"; pwErr.Error() != want {
		t.Fatalf("AuditPostWriteError.Error() = %q, want %q", pwErr.Error(), want)
	}
	defaultPW, err := ports.NewAuditPostWriteError(opID, nil)
	if err != nil || !errors.Is(defaultPW, ports.ErrAuditPostWrite) {
		t.Fatalf("NewAuditPostWriteError(nil) 异常: (%v, %v)", defaultPW, err)
	}
	if want := "ports: audit post-write failed (op=" + opID.String() + ")"; defaultPW.Error() != want {
		t.Fatalf("默认 cause AuditPostWriteError.Error() = %q, want %q", defaultPW.Error(), want)
	}
}

func TestAuditPostWriteErrorInvalidGuards(t *testing.T) {
	var typedNil *ports.AuditPostWriteError
	var zeroStruct ports.AuditPostWriteError
	for _, bad := range []*ports.AuditPostWriteError{typedNil, &zeroStruct} {
		if bad.IsValid() || !bad.OperationID().IsZero() || bad.Unwrap() != nil || bad.Error() != ports.ErrAuditPostWrite.Error() {
			t.Fatalf("无效 *AuditPostWriteError 访问器行为异常: valid=%v err=%q unwrap=%v", bad.IsValid(), bad.Error(), bad.Unwrap())
		}
		if bad.Is(ports.ErrAuditPostWrite) || errors.Is(bad, ports.ErrAuditPostWrite) || errors.Is(bad, io.EOF) {
			t.Fatal("无效/typed-nil *AuditPostWriteError 不得匹配任何哨兵错误")
		}
	}
}

func TestAuditEntryInvariantsAndAccessors(t *testing.T) {
	pid, _ := ports.ParseProcessInstanceID("proc-inv-01")
	tid, _ := security.ParseTraceID("trace-inv-01")
	oid, _ := security.ParseOperationID("op-inv-01")
	bind, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "exec", Action: "run", NodeID: "n1",
	})
	ts := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)

	unkEntry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID: pid, TraceID: tid, OperationID: oid,
		Phase: ports.AuditPhaseFinalized, Outcome: ports.AuditOutcomeUnknown,
		Risk: security.RiskDangerous, Decision: security.DecisionKindNeedApproval,
		Binding: bind, Timestamp: ts, Duration: algebraic.Some(algebraic.FromStdDuration(10 * time.Millisecond)),
		ErrorCode: "E_UNKNOWN", Reason: "transport reset mid-flight",
	})
	if err != nil || !unkEntry.IsValid() || unkEntry.Outcome() != ports.AuditOutcomeUnknown ||
		!unkEntry.ProcessID().Equal(pid) || !unkEntry.TraceID().Equal(tid) || !unkEntry.OperationID().Equal(oid) ||
		unkEntry.Phase() != ports.AuditPhaseFinalized || unkEntry.Risk() != security.RiskDangerous ||
		unkEntry.Decision() != security.DecisionKindNeedApproval || !unkEntry.Binding().Equal(bind) ||
		!unkEntry.Timestamp().Equal(ts) || unkEntry.ErrorCode() != "E_UNKNOWN" || unkEntry.Reason() != "transport reset mid-flight" {
		t.Fatalf("AuditOutcomeUnknown 构造或访问器异常: %v", err)
	}
	if dur, ok := unkEntry.Duration().Get(); !ok || dur.Std() != 10*time.Millisecond {
		t.Fatalf("AuditEntry.Duration 异常: (%v, %v)", dur, ok)
	}

	for _, dec := range []security.DecisionKind{security.DecisionKindDeny, security.DecisionKindNeedApproval} {
		if _, dErr := ports.NewAuditEntry(ports.AuditEntrySpec{
			ProcessID: pid, TraceID: tid, OperationID: oid,
			Phase: ports.AuditPhaseDenied, Outcome: ports.AuditOutcomeDenied,
			Risk: security.RiskModerate, Decision: dec, Binding: bind, Timestamp: ts,
		}); dErr != nil {
			t.Fatalf("AuditPhaseDenied 应接受决策 %s: %v", dec, dErr)
		}
	}

	badSpecs := []ports.AuditEntrySpec{
		{
			ProcessID:   pid,
			TraceID:     tid,
			OperationID: oid,
			Phase:       ports.AuditPhaseAuthorized,
			Outcome:     ports.AuditOutcomePending,
			Risk:        security.RiskSafe,
			Decision:    security.DecisionKindDeny,
			Binding:     bind,
			Timestamp:   ts,
		},
		{ProcessID: pid, TraceID: tid, OperationID: oid, Phase: ports.AuditPhaseFinalized, Outcome: ports.AuditOutcomeSucceeded, Risk: security.RiskSafe, Binding: bind, Timestamp: ts},
		{
			ProcessID:   pid,
			TraceID:     tid,
			OperationID: oid,
			Phase:       ports.AuditPhaseDenied,
			Outcome:     ports.AuditOutcomeDenied,
			Risk:        security.RiskSafe,
			Decision:    security.DecisionKindAllow,
			Binding:     bind,
			Timestamp:   ts,
		},
		{
			ProcessID:   pid,
			TraceID:     tid,
			OperationID: oid,
			Phase:       ports.AuditPhaseAuthorized,
			Outcome:     ports.AuditOutcomeUnknown,
			Risk:        security.RiskSafe,
			Decision:    security.DecisionKindAllow,
			Binding:     bind,
			Timestamp:   ts,
		},
		{
			ProcessID:   pid,
			TraceID:     tid,
			OperationID: oid,
			Phase:       ports.AuditPhaseFinalized,
			Outcome:     ports.AuditOutcomeSucceeded,
			Risk:        security.RiskSafe,
			Decision:    security.DecisionKindAllow,
			Binding:     bind,
			Timestamp:   ts,
			Duration:    algebraic.Some(algebraic.FromStdDuration(-time.Second)),
		},
	}
	for i, sp := range badSpecs {
		if _, bErr := ports.NewAuditEntry(sp); bErr == nil {
			t.Fatalf("badSpecs[%d] 必须失败关闭", i)
		}
	}

	rep, err := ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
		ScannedLocks: 4, LiveLocksSkipped: 2, DeadLocksClaimed: 1, AbortedOperations: []security.OperationID{oid},
	})
	if err != nil || rep.ScannedLocks() != 4 || rep.LiveLocksSkipped() != 2 || rep.DeadLocksClaimed() != 1 || len(rep.AbortedOperations()) != 1 {
		t.Fatalf("CrashReconcileReport 访问器异常: %v", err)
	}
	sreq, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "T", Prompt: "P", Subject: "S", AllowEmpty: true})
	creq, _ := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Title: "CT", Message: "CM", Subject: "CS", Risk: security.RiskDangerous})
	treq, _ := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Title: "TT", Prompt: "TP", Subject: "TS", AllowEmpty: true})
	dig := security.DigestBytes([]byte("env"))
	aresp, _ := ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, dig, ports.ApprovalChannelTTY, "ok")
	if sreq.Title() != "T" || sreq.Prompt() != "P" || sreq.Subject() != "S" || !sreq.AllowEmpty() ||
		creq.Title() != "CT" || creq.Message() != "CM" || creq.Subject() != "CS" || creq.Risk() != security.RiskDangerous ||
		treq.Title() != "TT" || treq.Prompt() != "TP" || treq.Subject() != "TS" || !treq.AllowEmpty() ||
		!aresp.Approved() || aresp.Verdict() != security.VerdictAllow || !aresp.EnvelopeDigest().Equal(dig) || aresp.Comment() != "ok" {
		t.Fatal("交互端口值对象访问器返回值不匹配")
	}
}

func TestMiscConstructorsAndValidation(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte("pub")))
	pk, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm: "ssh-ed25519", Fingerprint: fp, WireBlob: []byte{1, 2, 3}, Comment: "ops",
	})
	if err != nil || !pk.IsValid() {
		t.Fatalf("NewPublicKeyInfo 失败: (%v, %v)", pk, err)
	}
	if _, err := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: pk, Mode: option.StrictHostKeyCheckingYes,
	}); err != nil {
		t.Fatalf("NewHostTrustRequest 失败: %v", err)
	}
	var zeroRev ports.Revision
	if _, err := ports.NewInventorySnapshot(zeroRev, inventory.EmptyGraph()); err == nil {
		t.Fatal("零值 Revision 构造 InventorySnapshot 必须失败关闭")
	}
	if _, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "a.txt", Size: -1, Mode: 0o600}); err == nil {
		t.Fatal("负文件大小必须失败关闭")
	}
	if _, err := ports.NewLocalDirEntry("CON", fs.ModePerm, 10, time.Time{}); err == nil {
		t.Fatal("非法本地目录项名 CON 必须失败关闭")
	}
	verifyLocalDirEntryModTimeAndStatVFS(t)
	if _, err := ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0), Stdout: []byte("ok")}); err != nil {
		t.Fatalf("NewProcessResult 失败: %v", err)
	}
	sock, _ := pathalg.ParseLocalSourcePath("/tmp/xops-mux.sock")
	if _, err := ports.NewMuxControlRequest(ports.MuxActionForward, sock, algebraic.None[ports.ForwardSpec]()); err == nil {
		t.Fatal("forward 动作缺少 ForwardSpec 必须失败关闭")
	}
	if _, err := ports.NewMuxControlRequest(ports.MuxActionCheck, sock, algebraic.None[ports.ForwardSpec]()); err != nil {
		t.Fatalf("NewMuxControlRequest check 失败: %v", err)
	}
	if _, err := ports.NewSignature("ssh-ed25519", []byte{9, 8, 7}); err != nil {
		t.Fatalf("NewSignature 失败: %v", err)
	}
	if _, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "ok.txt", Size: 12, Mode: 0o600, ModTime: time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatalf("NewLocalFileInfo 失败: %v", err)
	}
	var typedNilAuditErr *ports.AuditPostWriteError
	if typedNilAuditErr.IsValid() || typedNilAuditErr.Is(ports.ErrAuditPostWrite) {
		t.Fatal("typed-nil *AuditPostWriteError 必须失败关闭且不匹配 ErrAuditPostWrite")
	}
	verifyJournalSnapshotConstructors(t)
}

func verifyJournalSnapshotConstructors(t *testing.T) {
	t.Helper()
	opID, _ := security.ParseOperationID("op-journal-snap-1")
	rp, _ := pathalg.ParseRemotePath("/tmp/a.bin")
	dest, _ := fsm.NewUploadDest(rp)
	rec1, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: 1, Seq: 1, Kind: fsm.JournalRecordInit,
		TransferID: opID, Dest: algebraic.Some(dest), TotalBytes: 10,
	})
	if err != nil {
		t.Fatalf("NewTransferJournalRecord: %v", err)
	}
	snap, err := ports.NewJournalGenerationSnapshot(1, []fsm.TransferJournalRecord{rec1})
	if err != nil || !snap.IsValid() || snap.Corrupt() || snap.Err() != nil || snap.Generation() != 1 || len(snap.Records()) != 1 || snap.PartialRecords() != nil {
		t.Fatalf("NewJournalGenerationSnapshot 异常: (%+v, %v)", snap, err)
	}
	if _, err := ports.NewJournalGenerationSnapshot(2, []fsm.TransferJournalRecord{rec1}); err == nil {
		t.Fatal("跨世代记录构造 JournalGenerationSnapshot 必须失败关闭")
	}
	if _, err := ports.NewJournalGenerationSnapshot(1, nil); err == nil {
		t.Fatal("空记录构造 JournalGenerationSnapshot 必须失败关闭")
	}
	corrupt, err := ports.NewCorruptJournalGenerationSnapshot(2, ports.ErrCorruptData)
	if err != nil || !corrupt.IsValid() || !corrupt.Corrupt() || !errors.Is(
		corrupt.Err(),
		ports.ErrCorruptData,
	) || corrupt.Generation() != 2 || corrupt.Records() != nil || corrupt.PartialRecords() != nil {
		t.Fatalf("NewCorruptJournalGenerationSnapshot(header corrupt) 异常: (%+v, %v)", corrupt, err)
	}
	verifyCorruptJournalSnapshotPrefix(t, rec1)
}

func verifyCorruptJournalSnapshotPrefix(t *testing.T, rec1 fsm.TransferJournalRecord) {
	t.Helper()
	prefix := []fsm.TransferJournalRecord{rec1}
	corruptWithPrefix, err := ports.NewCorruptJournalGenerationSnapshot(1, ports.ErrCorruptData, prefix...)
	if err != nil || !corruptWithPrefix.IsValid() || !corruptWithPrefix.Corrupt() || corruptWithPrefix.Records() != nil ||
		len(corruptWithPrefix.PartialRecords()) != 1 || !corruptWithPrefix.PartialRecords()[0].Equal(rec1) {
		t.Fatalf("NewCorruptJournalGenerationSnapshot(partialPrefix) 异常: (%+v, %v)", corruptWithPrefix, err)
	}
	var zeroRec fsm.TransferJournalRecord
	prefix[0] = zeroRec
	gotPartial := corruptWithPrefix.PartialRecords()
	gotPartial[0] = zeroRec
	if gotAgain := corruptWithPrefix.PartialRecords(); len(gotAgain) != 1 || !gotAgain[0].Equal(rec1) {
		t.Fatalf("PartialRecords() 必须返回独立防御性克隆副本: %+v", gotAgain)
	}
	corruptGen1Empty, err := ports.NewCorruptJournalGenerationSnapshot(1, ports.ErrCorruptData)
	if err != nil || corruptWithPrefix.Equal(corruptGen1Empty) {
		t.Fatal("含前缀与空前缀的同代损坏快照 Equal 不得相等")
	}
	if _, err := ports.NewCorruptJournalGenerationSnapshot(2, ports.ErrCorruptData, rec1); err == nil {
		t.Fatal("跨世代 partialPrefix 构造损坏快照必须失败关闭")
	}
	if _, err := ports.NewCorruptJournalGenerationSnapshot(1, ports.ErrCorruptData, zeroRec); err == nil {
		t.Fatal("无效 partialPrefix 记录构造损坏快照必须失败关闭")
	}
	if _, err := ports.NewCorruptJournalGenerationSnapshot(0, ports.ErrCorruptData); err == nil {
		t.Fatal("零世代号构造损坏快照必须失败关闭")
	}
	if _, err := ports.NewCorruptJournalGenerationSnapshot(1, nil); err == nil {
		t.Fatal("nil 错误构造损坏快照必须失败关闭")
	}
}

func TestPromptRequestStructuredMessagesAndFailClosed(t *testing.T) {
	var (
		zeroSec  ports.SecretPromptRequest
		zeroConf ports.ConfirmRequest
		zeroTxt  ports.TextPromptRequest
	)
	if !zeroSec.TitleMessage().IsNone() || !zeroSec.BodyMessage().IsNone() ||
		!zeroConf.TitleMessage().IsNone() || !zeroConf.BodyMessage().IsNone() ||
		!zeroTxt.TitleMessage().IsNone() || !zeroTxt.BodyMessage().IsNone() {
		t.Fatal("零值交互请求的结构化消息访问器必须返回 None")
	}

	titleMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	bodyMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "web-01"))
	bodyMsgAlt := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "web-02"))

	sPlain, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), Subject: "web-01"})
	if err != nil || !sPlain.TitleMessage().IsNone() || !sPlain.BodyMessage().IsNone() {
		t.Fatalf("无结构化消息构造 SecretPromptRequest 异常: err=%v", err)
	}
	sMsg1, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), Subject: "web-01",
		TitleMessage: algebraic.Some(titleMsg), BodyMessage: algebraic.Some(bodyMsg),
	})
	sMsg2, err2 := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), Subject: "web-01",
		TitleMessage: algebraic.Some(titleMsg), BodyMessage: algebraic.Some(bodyMsg),
	})
	sMsgDiff, err3 := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), Subject: "web-01",
		TitleMessage: algebraic.Some(titleMsg), BodyMessage: algebraic.Some(bodyMsgAlt),
	})
	if err != nil || err2 != nil || err3 != nil || !sMsg1.Equal(sMsg2) || sMsg1.Equal(sPlain) || sMsg1.Equal(sMsgDiff) {
		t.Fatalf("SecretPromptRequest 结构化消息 Equal 语义异常: errs=(%v,%v,%v)", err, err2, err3)
	}
	if gotT, okT := sMsg1.TitleMessage().Get(); !okT || !gotT.Equal(titleMsg) {
		t.Fatalf("SecretPromptRequest.TitleMessage 不匹配: ok=%v", okT)
	}
	if gotB, okB := sMsg1.BodyMessage().Get(); !okB || !gotB.Equal(bodyMsg) {
		t.Fatalf("SecretPromptRequest.BodyMessage 不匹配: ok=%v", okB)
	}

	cTitle := domi18n.NewMessage(domi18n.KeyInteractMuxConfirmTitle)
	cBody := domi18n.NewMessage(domi18n.KeyInteractMuxStartBody)
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title: cTitle.Canonical(), Message: cBody.Canonical(), Subject: "web-01", Risk: security.RiskModerate,
		TitleMessage: algebraic.Some(cTitle), BodyMessage: algebraic.Some(cBody),
	})
	gotCT, okCT := cReq.TitleMessage().Get()
	gotCB, okCB := cReq.BodyMessage().Get()
	if err != nil || !okCT || !gotCT.Equal(cTitle) || !okCB || !gotCB.Equal(cBody) {
		t.Fatalf("ConfirmRequest 结构化消息访问器异常: err=%v", err)
	}

	tTitle := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title: tTitle.Canonical(), Prompt: "OTP:", Subject: "web-01", AllowEmpty: true,
		TitleMessage: algebraic.Some(tTitle),
	})
	gotTT, okTT := tReq.TitleMessage().Get()
	if err != nil || !okTT || !gotTT.Equal(tTitle) || !tReq.BodyMessage().IsNone() {
		t.Fatalf("TextPromptRequest 结构化消息访问器异常: err=%v", err)
	}

	assertInvalidPromptMessagesRejected(t)
	assertAdversarialPromptMessagesRejected(t)
}

func assertAdversarialPromptMessagesRejected(t *testing.T) {
	t.Helper()
	nestedChild := domi18n.NewMessageWithFallback(domi18n.MessageID("test.nested.child"), "{k}", domi18n.Str("k", "ok"))
	nestedValid := domi18n.NewMessageWithFallback(domi18n.MessageID("test.nested.parent"), "Parent: {c}", domi18n.Msg("c", nestedChild))
	if _, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title: "T", Prompt: "P", TitleMessage: algebraic.Some(nestedValid), BodyMessage: algebraic.Some(nestedValid),
	}); err != nil {
		t.Fatalf("合法嵌套结构化提示消息应通过校验，实际: %v", err)
	}

	assertControlCharPromptMessagesRejected(t)
	assertNestedBudgetPromptMessagesRejected(t)
}

func assertControlCharPromptMessagesRejected(t *testing.T) {
	t.Helper()
	osc52Fallback := domi18n.NewMessageWithFallback(domi18n.MessageID("test.osc"), "\x1b]52;c;YQ==\x07ok")
	hugeANSI := domi18n.NewMessageWithFallback(domi18n.MessageID("test.ansi"), strings.Repeat("\x1b[31m", 800)+"ok")
	bidiFallback := domi18n.NewMessageWithFallback(domi18n.MessageID("test.bidi"), "Trust \u202ehost")
	oscParam := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "web\x1b]52;c;YQ==\x07"))
	bidiDangling := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle, domi18n.BoundStr("extra", "safe\u202eoverride"))
	trailingLF := domi18n.NewMessageWithFallback(domi18n.MessageID("test.lf"), "ok\n")
	nestedBadLeaf := domi18n.NewMessageWithFallback(
		domi18n.MessageID("test.nested.bad"), "",
		domi18n.Msg("child", domi18n.NewMessageWithFallback(domi18n.MessageID("test.leaf"), "", domi18n.Str("v", "bad\u202e"))),
	)
	nestedBadFB := domi18n.NewMessageWithFallback(
		domi18n.MessageID("test.nested.badfb"), "ok",
		domi18n.Msg("child", domi18n.NewMessageWithFallback(domi18n.MessageID("test.leaf"), "\x1b[2Jclear")),
	)

	for i, msg := range []domi18n.Message{
		osc52Fallback, hugeANSI, bidiFallback, oscParam, bidiDangling, trailingLF, nestedBadLeaf, nestedBadFB,
	} {
		if _, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(msg)}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("含控制/Bidi 字符 TitleMessage #%d 应返回 ErrInvalidArgument，实际: %v", i, err)
		}
		if _, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "M", Risk: security.RiskModerate, BodyMessage: algebraic.Some(msg)}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("含控制/Bidi 字符 BodyMessage #%d 应返回 ErrInvalidArgument，实际: %v", i, err)
		}
	}
}

func assertNestedBudgetPromptMessagesRejected(t *testing.T) {
	t.Helper()
	emptyFBTitleOverflow := domi18n.NewMessageWithFallback(
		domi18n.MessageID("a.b"), "",
		domi18n.Msg("c", domi18n.NewMessageWithFallback(domi18n.MessageID("c.d"), "", domi18n.Str("x", strings.Repeat("t", 130)))),
	)
	emptyFBBodyOverflow := domi18n.NewMessageWithFallback(
		domi18n.MessageID("a.b"), "",
		domi18n.Msg("c", domi18n.NewMessageWithFallback(domi18n.MessageID("c.d"), "", domi18n.Str("x", strings.Repeat("b", 520)))),
	)
	leaf1 := domi18n.NewMessageWithFallback(domi18n.MessageID("l.one"), "", domi18n.Str("a", strings.Repeat("x", 200)), domi18n.Str("b", strings.Repeat("y", 200)))
	leaf2 := domi18n.NewMessageWithFallback(domi18n.MessageID("l.two"), "", domi18n.Str("c", strings.Repeat("z", 200)))
	cumulativeOverflow := domi18n.NewMessageWithFallback(domi18n.MessageID("p.root"), "ok", domi18n.Msg("m1", leaf1), domi18n.Msg("m2", leaf2))
	ampChild := domi18n.NewMessageWithFallback(domi18n.MessageID("a.amp"), strings.Repeat("{x}", 20), domi18n.Str("x", strings.Repeat("q", 30)))
	ampParent := domi18n.NewMessageWithFallback(domi18n.MessageID("p.amp"), "", domi18n.Msg("c", ampChild))

	cases := []struct {
		name string
		err  error
	}{
		{"title_nested_empty_fb", func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(emptyFBTitleOverflow)})
			return e
		}()},
		{"body_nested_empty_fb", func() error {
			_, e := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "P", BodyMessage: algebraic.Some(emptyFBBodyOverflow)})
			return e
		}()},
		{"body_cumulative_tree", func() error {
			_, e := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "M", Risk: security.RiskModerate, BodyMessage: algebraic.Some(cumulativeOverflow)})
			return e
		}()},
		{"body_nested_amplification", func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", BodyMessage: algebraic.Some(ampParent)})
			return e
		}()},
	}
	for _, tc := range cases {
		if !errors.Is(tc.err, ports.ErrInvalidArgument) {
			t.Fatalf("嵌套预算绕过用例 %s 应返回 ErrInvalidArgument，实际: %v", tc.name, tc.err)
		}
	}
}

func assertInvalidPromptMessagesRejected(t *testing.T) {
	t.Helper()
	var zeroMsg domi18n.Message
	badTitleMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", strings.Repeat("a", 150)))
	badBodyMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", strings.Repeat("b", 600)))
	danglingParamMsg := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle, domi18n.BoundStr("extra", strings.Repeat("c", 200)))

	for i, err := range []error{
		func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", BodyMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "M", Risk: security.RiskModerate, TitleMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "M", Risk: security.RiskModerate, BodyMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "P", BodyMessage: algebraic.Some(zeroMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(badTitleMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "P", BodyMessage: algebraic.Some(badBodyMsg)})
			return e
		}(),
		func() error {
			_, e := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "P", TitleMessage: algebraic.Some(danglingParamMsg)})
			return e
		}(),
	} {
		if !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法结构化提示消息 #%d 应返回 ErrInvalidArgument，实际: %v", i, err)
		}
	}
}

func verifyLocalDirEntryModTimeAndStatVFS(t *testing.T) {
	t.Helper()
	ts := time.Date(2026, 11, 25, 12, 30, 0, 0, time.FixedZone("CST", 8*3600))
	ent, err := ports.NewLocalDirEntry("data.bin", 0o644, 42, ts)
	if err != nil || !ent.IsValid() || !ent.ModTime().Equal(ts.UTC()) {
		t.Fatalf("NewLocalDirEntry ModTime 异常: (%v, %v)", ent.ModTime(), err)
	}
	if _, err := ports.NewLocalDirEntry("bad.bin", 0o644, 1, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("越界 ModTime 须返回 ErrInvalidArgument, got=%v", err)
	}
	var zeroVFS ports.RemoteStatVFS
	if zeroVFS.IsValid() || !zeroVFS.IsZero() || zeroVFS.AvailableBytes() != 0 || zeroVFS.TotalBytes() != 0 || zeroVFS.FreeBytes() != 0 || zeroVFS.BlockSize() != 0 {
		t.Fatal("零值 RemoteStatVFS 必须失败关闭")
	}
	if _, err := ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{TotalBlocks: 10}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("BlockSize==0 必须失败关闭, got=%v", err)
	}
	vfs, err := ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
		BlockSize: 4096, TotalBlocks: 100, FreeBlocks: 60, AvailableBlocks: 50,
		TotalInodes: 1000, FreeInodes: 800, AvailableInodes: 700, Flags: 1, NameMax: 255,
	})
	if err != nil || !vfs.IsValid() || !vfs.ReadOnly() || vfs.TotalBytes() != 409600 || vfs.FreeBytes() != 245760 || vfs.AvailableBytes() != 204800 {
		t.Fatalf("RemoteStatVFS 字段或换算错误: (%+v, %v)", vfs, err)
	}
	verifyStatVFSOverflowAndJSON(t, vfs)
	normIO := (ports.InteractiveProcessIO{}).Normalized()
	if normIO.Stdin != nil || normIO.Stdout != nil || normIO.Stderr != nil {
		t.Fatalf("InteractiveProcessIO.Normalized 应保持 nil 流直连 os.DevNull: %+v", normIO)
	}
}

func verifyStatVFSOverflowAndJSON(t *testing.T, vfs ports.RemoteStatVFS) {
	t.Helper()
	huge, err := ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
		BlockSize: 4096, TotalBlocks: math.MaxUint64, FreeBlocks: math.MaxUint64 / 2, AvailableBlocks: math.MaxUint64,
	})
	if err != nil || huge.TotalBytes() != math.MaxUint64 || huge.FreeBytes() != math.MaxUint64 || huge.AvailableBytes() != math.MaxUint64 {
		t.Fatalf("RemoteStatVFS 溢出乘法必须饱和至 MaxUint64: (%d,%d,%d,%v)", huge.TotalBytes(), huge.FreeBytes(), huge.AvailableBytes(), err)
	}
	raw, err := jsonv2.Marshal(vfs)
	if err != nil {
		t.Fatalf("Marshal RemoteStatVFS 失败: %v", err)
	}
	var round ports.RemoteStatVFS
	if err := jsonv2.Unmarshal(raw, &round); err != nil || !round.Equal(vfs) {
		t.Fatalf("Unmarshal RemoteStatVFS 往返失败: (%+v, %v)", round, err)
	}
}
