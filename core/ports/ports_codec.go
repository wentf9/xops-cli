package ports

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"io/fs"

	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// 本文件集中维护 core/ports 全部失败关闭枚举的 TextCodec 与不透明值对象的严格 json/v2 编解码入口，
// 具体名称表、线缆 DTO 与通用校验算法下沉至 core/ports/internal/portscheck。
type (
	jEnc = *jsontext.Encoder
	jDec = *jsontext.Decoder
)

func epErr[T pc.PortEnum](raw string, err error) (T, error) { return pc.ParseEnum[T](raw, err) }
func eaErr[T pc.PortEnum](b []byte, v T, e error) ([]byte, error) {
	return pc.AppendEnumText(b, v, e)
}
func euErr[T pc.PortEnum](dst *T, t []byte, err error) error {
	return pc.UnmarshalEnumText(dst, t, ErrNilReceiver, err)
}
func ep[T pc.PortEnum](s string) (T, error)           { return epErr[T](s, ErrInvalidArgument) }
func epA[T pc.PortEnum](s string) (T, error)          { return epErr[T](s, ErrInvalidAuditEntry) }
func ea[T pc.PortEnum](b []byte, v T) ([]byte, error) { return eaErr(b, v, ErrInvalidArgument) }
func eu[T pc.PortEnum](dst *T, t []byte) error        { return euErr(dst, t, ErrInvalidArgument) }
func enc[W any](e jEnc, ok bool, w W) error {
	return pc.MarshalValidJSON(e, ok, ErrInvalidArgument, ErrInvalidArgument, w)
}
func dec[T, W any](d *T, c jDec, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONWithNullReject(d, c, ErrNilReceiver, ErrInvalidArgument, fn)
}
func encE[W any](e jEnc, ok bool, err error, w W) error {
	return pc.MarshalValidJSON(e, ok, ErrInvalidArgument, err, w)
}
func decE[T, W any](d *T, c jDec, err error, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONWithNullReject(d, c, ErrNilReceiver, err, fn)
}
func decReq[T, W any](d *T, c jDec, err error, field string, ok func(W) bool, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONReq(d, c, ErrNilReceiver, err, field, ok, fn)
}

// 全部 12 个失败关闭端口枚举的 Parse / IsValid / IsZero / String 与 TextCodec 统一实现。
func ParseLockMode(s string) (LockMode, error) { return epErr[LockMode](s, ErrInvalidLockMode) }
func (m LockMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.LockModeMinValidCode, pc.LockModeMaxValidCode)
}
func (m LockMode) IsZero() bool                              { return m == LockModeInvalid }
func (m LockMode) String() string                            { return pc.LockModeName(uint8(m)) }
func (m LockMode) AppendText(b []byte) ([]byte, error)       { return eaErr(b, m, ErrInvalidLockMode) }
func (m LockMode) MarshalText() ([]byte, error)              { return m.AppendText(nil) }
func (m *LockMode) UnmarshalText(t []byte) error             { return euErr(m, t, ErrInvalidLockMode) }
func ParseHostTrustStatus(s string) (HostTrustStatus, error) { return ep[HostTrustStatus](s) }
func (s HostTrustStatus) IsValid() bool {
	return pc.InEnumRange(uint8(s), pc.HostTrustMinValidCode, pc.HostTrustMaxValidCode)
}
func (s HostTrustStatus) IsZero() bool                         { return s == HostTrustStatusInvalid }
func (s HostTrustStatus) String() string                       { return pc.HostTrustStatusName(uint8(s)) }
func (s HostTrustStatus) AppendText(b []byte) ([]byte, error)  { return ea(b, s) }
func (s HostTrustStatus) MarshalText() ([]byte, error)         { return s.AppendText(nil) }
func (s *HostTrustStatus) UnmarshalText(t []byte) error        { return eu(s, t) }
func ParseForwardDirection(s string) (ForwardDirection, error) { return ep[ForwardDirection](s) }
func (d ForwardDirection) IsValid() bool {
	return pc.InEnumRange(uint8(d), pc.ForwardDirMinValidCode, pc.ForwardDirMaxValidCode)
}
func (d ForwardDirection) IsZero() bool                        { return d == ForwardDirectionInvalid }
func (d ForwardDirection) String() string                      { return pc.ForwardDirectionName(uint8(d)) }
func (d ForwardDirection) AppendText(b []byte) ([]byte, error) { return ea(b, d) }
func (d ForwardDirection) MarshalText() ([]byte, error)        { return d.AppendText(nil) }
func (d *ForwardDirection) UnmarshalText(t []byte) error       { return eu(d, t) }
func ParseForwardEndpointKind(s string) (ForwardEndpointKind, error) {
	return ep[ForwardEndpointKind](s)
}
func (k ForwardEndpointKind) IsValid() bool {
	return pc.InEnumRange(uint8(k), pc.ForwardEndMinValidCode, pc.ForwardEndMaxValidCode)
}
func (k ForwardEndpointKind) IsZero() bool                        { return k == ForwardEndpointInvalid }
func (k ForwardEndpointKind) String() string                      { return pc.ForwardEndpointKindName(uint8(k)) }
func (k ForwardEndpointKind) AppendText(b []byte) ([]byte, error) { return ea(b, k) }
func (k ForwardEndpointKind) MarshalText() ([]byte, error)        { return k.AppendText(nil) }
func (k *ForwardEndpointKind) UnmarshalText(t []byte) error       { return eu(k, t) }
func ParseMuxControlAction(s string) (MuxControlAction, error)    { return ep[MuxControlAction](s) }
func (a MuxControlAction) IsValid() bool {
	return pc.InEnumRange(uint8(a), pc.MuxActionMinValidCode, pc.MuxActionMaxValidCode)
}
func (a MuxControlAction) IsZero() bool                        { return a == MuxActionInvalid }
func (a MuxControlAction) String() string                      { return pc.MuxControlActionName(uint8(a)) }
func (a MuxControlAction) AppendText(b []byte) ([]byte, error) { return ea(b, a) }
func (a MuxControlAction) MarshalText() ([]byte, error)        { return a.AppendText(nil) }
func (a *MuxControlAction) UnmarshalText(t []byte) error       { return eu(a, t) }
func ParseRemoteFileType(s string) (RemoteFileType, error)     { return ep[RemoteFileType](s) }
func (t RemoteFileType) IsValid() bool {
	return pc.InEnumRange(uint8(t), pc.RemoteFileMinValidCode, pc.RemoteFileMaxValidCode)
}
func (t RemoteFileType) IsZero() bool                        { return t == RemoteFileTypeInvalid }
func (t RemoteFileType) String() string                      { return pc.RemoteFileTypeName(uint8(t)) }
func (t RemoteFileType) AppendText(b []byte) ([]byte, error) { return ea(b, t) }
func (t RemoteFileType) MarshalText() ([]byte, error)        { return t.AppendText(nil) }
func (t *RemoteFileType) UnmarshalText(b []byte) error       { return eu(t, b) }
func ParseAuditPhase(s string) (AuditPhase, error)           { return epA[AuditPhase](s) }
func (p AuditPhase) IsValid() bool {
	return pc.InEnumRange(uint8(p), pc.AuditPhaseMinValidCode, pc.AuditPhaseMaxValidCode)
}
func (p AuditPhase) IsZero() bool                        { return p == AuditPhaseInvalid }
func (p AuditPhase) String() string                      { return pc.AuditPhaseName(uint8(p)) }
func (p AuditPhase) AppendText(b []byte) ([]byte, error) { return eaErr(b, p, ErrInvalidAuditEntry) }
func (p AuditPhase) MarshalText() ([]byte, error)        { return p.AppendText(nil) }
func (p *AuditPhase) UnmarshalText(t []byte) error       { return euErr(p, t, ErrInvalidAuditEntry) }
func ParseAuditOutcome(s string) (AuditOutcome, error)   { return epA[AuditOutcome](s) }
func (o AuditOutcome) IsValid() bool {
	return pc.InEnumRange(uint8(o), pc.AuditOutcomeMinValidCode, pc.AuditOutcomeMaxValidCode)
}
func (o AuditOutcome) IsZero() bool                        { return o == AuditOutcomeInvalid }
func (o AuditOutcome) String() string                      { return pc.AuditOutcomeName(uint8(o)) }
func (o AuditOutcome) AppendText(b []byte) ([]byte, error) { return eaErr(b, o, ErrInvalidAuditEntry) }
func (o AuditOutcome) MarshalText() ([]byte, error)        { return o.AppendText(nil) }
func (o *AuditOutcome) UnmarshalText(t []byte) error       { return euErr(o, t, ErrInvalidAuditEntry) }
func ParseVaultState(s string) (VaultState, error)         { return ep[VaultState](s) }
func (s VaultState) IsValid() bool {
	return pc.InEnumRange(uint8(s), pc.VaultStateMinValidCode, pc.VaultStateMaxValidCode)
}
func (s VaultState) IsZero() bool                            { return s == VaultStateInvalid }
func (s VaultState) String() string                          { return pc.VaultStateName(uint8(s)) }
func (s VaultState) AppendText(b []byte) ([]byte, error)     { return ea(b, s) }
func (s VaultState) MarshalText() ([]byte, error)            { return s.AppendText(nil) }
func (s *VaultState) UnmarshalText(t []byte) error           { return eu(s, t) }
func ParseVaultUnlockMode(s string) (VaultUnlockMode, error) { return ep[VaultUnlockMode](s) }
func (m VaultUnlockMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.VaultUnlockModeMinValidCode, pc.VaultUnlockModeMaxValidCode)
}
func (m VaultUnlockMode) IsZero() bool                        { return m == VaultUnlockModeInvalid }
func (m VaultUnlockMode) String() string                      { return pc.VaultUnlockModeName(uint8(m)) }
func (m VaultUnlockMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m VaultUnlockMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *VaultUnlockMode) UnmarshalText(t []byte) error       { return eu(m, t) }
func ParseTUNMode(s string) (TUNMode, error)                  { return ep[TUNMode](s) }
func (m TUNMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.TUNModeMinValidCode, pc.TUNModeMaxValidCode)
}
func (m TUNMode) IsZero() bool                               { return m == TUNModeInvalid }
func (m TUNMode) String() string                             { return pc.TUNModeName(uint8(m)) }
func (m TUNMode) AppendText(b []byte) ([]byte, error)        { return ea(b, m) }
func (m TUNMode) MarshalText() ([]byte, error)               { return m.AppendText(nil) }
func (m *TUNMode) UnmarshalText(t []byte) error              { return eu(m, t) }
func ParsePrivilegeMethod(s string) (PrivilegeMethod, error) { return ep[PrivilegeMethod](s) }
func (m PrivilegeMethod) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.PrivilegeMethodMinValidCode, pc.PrivilegeMethodMaxValidCode)
}
func (m PrivilegeMethod) IsZero() bool                        { return m == PrivilegeMethodInvalid }
func (m PrivilegeMethod) String() string                      { return pc.PrivilegeMethodName(uint8(m)) }
func (m PrivilegeMethod) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m PrivilegeMethod) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *PrivilegeMethod) UnmarshalText(t []byte) error       { return eu(m, t) }

func decodeDurWire(w pc.DurWire[Revision]) (DurabilityOutcome, error) {
	return pc.DecodeDurabilityWire(w, ErrInvalidDurability, NewDurabilityCommitted, NewDurabilityNotApplied, NewDurabilityAppliedNotDurable, NewDurabilityOutcomeUnknown)
}
func decFwd(w pc.FwdWire[ForwardDirection, ForwardEndpointKind, TUNSpec]) (ForwardSpec, error) {
	return pc.DecodeForwardWire(w, w.Direction == ForwardTUN, w.BindKind == ForwardEndpointInvalid, w.TargetKind == ForwardEndpointInvalid, ErrInvalidArgument, NewTypedForwardSpec, NewForwardTUNSpec, func(s ForwardSpec) (string, string) { return s.BindAddr(), s.TargetAddr() })
}
func decSSHFP(w pc.SSHFPWire) (SSHFPRecord, error) {
	a, t, d, ok, err := pc.DecodeSSHFPWire(w, ErrInvalidArgument)
	if err != nil {
		return SSHFPRecord{}, err
	}
	return NewSSHFPRecord(SSHFPRecordSpec{a, t, d, ok})
}
func decPubKey(w pc.PubKeyWire) (PublicKeyInfo, error) {
	blob, err := pc.DecodePubKeyWire(w, ErrInvalidArgument)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return NewPublicKeyInfo(PublicKeyInfoSpec{w.Algorithm, w.Fingerprint, blob, w.Comment})
}

// MarshalJSONTo 与 UnmarshalJSONFrom 实现全包不可变值对象的严格 json/v2 编解码。
func (d DurabilityOutcome) MarshalJSONTo(e jEnc) error {
	return encE(e, d.IsValid(), ErrInvalidDurability, pc.DurWire[Revision]{Status: d.status, Revision: d.revision, Detail: d.detail})
}
func (d *DurabilityOutcome) UnmarshalJSONFrom(c jDec) error {
	return decE(d, c, ErrInvalidDurability, decodeDurWire)
}
func (h OpenSSHVirtualHost) MarshalJSONTo(e jEnc) error {
	return enc(e, h.IsValid(), pc.VHostWire{Alias: h.s.Alias, SourceFile: h.s.SourceFile, Endpoint: h.s.Endpoint, User: h.s.User, Proxy: pc.ProxyRouteWire{R: h.s.Proxy}, Layer: h.s.Layer})
}
func (h *OpenSSHVirtualHost) UnmarshalJSONFrom(c jDec) error {
	return dec(h, c, func(w pc.VHostWire) (OpenSSHVirtualHost, error) {
		return NewOpenSSHVirtualHost(OpenSSHVirtualHostSpec{w.Alias, w.SourceFile, w.Endpoint, w.User, w.Proxy.R, w.Layer})
	})
}
func (l ReadLimits) MarshalJSONTo(e jEnc) error {
	return encE(e, l.IsValid(), ErrInvalidReadLimits, pc.LimWire{MaxBytes: l.maxBytes})
}
func (l *ReadLimits) UnmarshalJSONFrom(c jDec) error {
	return decE(l, c, ErrInvalidReadLimits, func(w pc.LimWire) (ReadLimits, error) { return NewReadLimits(w.MaxBytes) })
}
func (s VaultStatus) MarshalJSONTo(e jEnc) error      { return enc(e, s.IsValid(), s.s) }
func (s *VaultStatus) UnmarshalJSONFrom(c jDec) error { return dec(s, c, NewVaultStatus) }
func (r SSHFPRecord) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), pc.SSHFPWire{Algorithm: r.s.Algorithm, FingerprintType: r.s.FingerprintType, DigestB64: base64.StdEncoding.EncodeToString(r.s.Digest), Authenticated: pc.SomeOpt(r.s.Authenticated)})
}
func (r *SSHFPRecord) UnmarshalJSONFrom(c jDec) error { return dec(r, c, decSSHFP) }
func (k PublicKeyInfo) MarshalJSONTo(e jEnc) error {
	return enc(e, k.IsValid(), pc.PubKeyWire{Algorithm: k.s.Algorithm, Fingerprint: k.s.Fingerprint, WireBlobB64: base64.StdEncoding.EncodeToString(k.s.WireBlob), Comment: k.s.Comment})
}
func (k *PublicKeyInfo) UnmarshalJSONFrom(c jDec) error  { return dec(k, c, decPubKey) }
func (c HostTrustCheck) MarshalJSONTo(e jEnc) error      { return enc(e, c.IsValid(), c.s) }
func (c *HostTrustCheck) UnmarshalJSONFrom(d jDec) error { return dec(c, d, NewHostTrustCheck) }
func (p PTYRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, p.IsValid(), pc.PTYWire[TerminalSize]{Term: p.term, Size: p.size})
}
func (p *PTYRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(p, c, func(w pc.PTYWire[TerminalSize]) (PTYRequest, error) { return NewPTYRequest(w.Term, w.Size) })
}
func (f ForwardSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, f.IsValid(), pc.FwdWire[ForwardDirection, ForwardEndpointKind, TUNSpec]{Direction: f.direction, BindKind: f.bindKind, BindAddr: f.bindAddr, TargetKind: f.targetKind, TargetAddr: f.targetAddr, TUN: f.tun})
}
func (f *ForwardSpec) UnmarshalJSONFrom(c jDec) error { return dec(f, c, decFwd) }
func (s TUNSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), pc.TUNWire[TUNMode]{Mode: s.mode, LocalUnit: pc.SomeOpt(s.localUnit), RemoteUnit: pc.SomeOpt(s.remoteUnit)})
}
func (s *TUNSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "local_unit/remote_unit", func(w pc.TUNWire[TUNMode]) bool { return w.LocalUnit.IsSome() && w.RemoteUnit.IsSome() }, func(w pc.TUNWire[TUNMode]) (TUNSpec, error) {
		return NewTUNSpec(w.Mode, pc.UnwrapOpt(w.LocalUnit), pc.UnwrapOpt(w.RemoteUnit))
	})
}
func (o ForwardBindOptions) MarshalJSONTo(e jEnc) error      { return enc(e, o.IsValid(), o.s) }
func (o *ForwardBindOptions) UnmarshalJSONFrom(c jDec) error { return dec(o, c, NewForwardBindOptions) }
func (r PrivilegeRequest) MarshalJSONTo(e jEnc) error        { return enc(e, r.IsValid(), r.s) }
func (r *PrivilegeRequest) UnmarshalJSONFrom(c jDec) error   { return dec(r, c, NewPrivilegeRequest) }
func (r ShellProbeResult) MarshalJSONTo(e jEnc) error        { return enc(e, r.IsValid(), r.s) }
func (r *ShellProbeResult) UnmarshalJSONFrom(c jDec) error   { return dec(r, c, NewShellProbeResult) }
func (r MuxControlResponse) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), pc.MuxRespWire{Alive: pc.SomeOpt(r.alive), MasterPID: r.masterPID, Detail: r.detail})
}
func (r *MuxControlResponse) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "alive", func(w pc.MuxRespWire) bool { return w.Alive.IsSome() }, func(w pc.MuxRespWire) (MuxControlResponse, error) {
		return NewMuxControlResponse(pc.UnwrapOpt(w.Alive), w.MasterPID, w.Detail)
	})
}
func (a RemoteFileAnchor) MarshalJSONTo(e jEnc) error {
	return enc(e, a.IsValid(), pc.AnchorWire[RemoteFileType]{FileType: a.fileType, HasDevIno: a.hasDevIno, Dev: a.dev, Ino: a.ino})
}
func (a *RemoteFileAnchor) UnmarshalJSONFrom(c jDec) error {
	return dec(a, c, func(w pc.AnchorWire[RemoteFileType]) (RemoteFileAnchor, error) {
		return NewRemoteFileAnchor(w.FileType, w.HasDevIno, w.Dev, w.Ino)
	})
}
func (s RemoteFileStat) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), pc.RemoteStatWire[RemoteFileAnchor]{Path: s.s.Path, Size: pc.SomeOpt(s.s.Size), Mode: pc.SomeOpt(uint32(s.s.Mode)), ModTime: pc.OptModTime(s.s.ModTime), Anchor: s.s.Anchor})
}
func (s *RemoteFileStat) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "size/mode", func(w pc.RemoteStatWire[RemoteFileAnchor]) bool { return w.Size.IsSome() && w.Mode.IsSome() }, func(w pc.RemoteStatWire[RemoteFileAnchor]) (RemoteFileStat, error) {
		return NewRemoteFileStat(RemoteFileStatSpec{w.Path, pc.UnwrapOpt(w.Size), fs.FileMode(pc.UnwrapOpt(w.Mode)), pc.UnwrapOpt(w.ModTime), w.Anchor})
	})
}
func (e RemoteDirEntry) MarshalJSONTo(x jEnc) error {
	return enc(x, e.IsValid(), pc.RemoteDirWire[RemoteFileType]{Name: e.s.Name, FileType: e.s.FileType, Size: pc.SomeOpt(e.s.Size), Mode: pc.SomeOpt(uint32(e.s.Mode)), ModTime: pc.OptModTime(e.s.ModTime)})
}
func (e *RemoteDirEntry) UnmarshalJSONFrom(c jDec) error {
	return decReq(e, c, ErrInvalidArgument, "size/mode", func(w pc.RemoteDirWire[RemoteFileType]) bool { return w.Size.IsSome() && w.Mode.IsSome() }, func(w pc.RemoteDirWire[RemoteFileType]) (RemoteDirEntry, error) {
		return NewRemoteDirEntry(RemoteDirEntrySpec{w.Name, w.FileType, pc.UnwrapOpt(w.Size), fs.FileMode(pc.UnwrapOpt(w.Mode)), pc.UnwrapOpt(w.ModTime)})
	})
}
func (s RemoteWriteSpec) MarshalJSONTo(e jEnc) error      { return enc(e, s.IsValid(), s.in) }
func (s *RemoteWriteSpec) UnmarshalJSONFrom(c jDec) error { return dec(s, c, NewRemoteWriteSpec) }
func (s RemoteRenameSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), pc.RemoteRenameWire[RemoteFileAnchor]{ExpectedAnchor: s.in.ExpectedAnchor, NoClobber: pc.SomeOpt(s.in.NoClobber)})
}
func (r *RemoteRenameSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "no_clobber", func(w pc.RemoteRenameWire[RemoteFileAnchor]) bool { return w.NoClobber.IsSome() }, func(w pc.RemoteRenameWire[RemoteFileAnchor]) (RemoteRenameSpec, error) {
		return NewRemoteRenameSpec(RemoteRenameSpecInput{w.ExpectedAnchor, pc.UnwrapOpt(w.NoClobber)})
	})
}
func (e AuditEntry) MarshalJSONTo(x jEnc) error {
	return encE(x, e.IsValid(), ErrInvalidAuditEntry, pc.AuditWire[ProcessInstanceID, AuditPhase, AuditOutcome]{ProcessID: e.s.ProcessID, TraceID: e.s.TraceID, OperationID: e.s.OperationID, Phase: e.s.Phase, Outcome: e.s.Outcome, Risk: e.s.Risk, Decision: pc.SomeOpt(e.s.Decision), Binding: e.s.Binding, Timestamp: e.s.Timestamp.UTC(), Duration: e.s.Duration, ErrorCode: e.s.ErrorCode, Reason: e.s.Reason})
}
func (e *AuditEntry) UnmarshalJSONFrom(c jDec) error {
	return decReq(e, c, ErrInvalidAuditEntry, "decision", func(w pc.AuditWire[ProcessInstanceID, AuditPhase, AuditOutcome]) bool { return w.Decision.IsSome() }, func(w pc.AuditWire[ProcessInstanceID, AuditPhase, AuditOutcome]) (AuditEntry, error) {
		return NewAuditEntry(AuditEntrySpec{w.ProcessID, w.TraceID, w.OperationID, w.Phase, w.Outcome, w.Risk, pc.UnwrapOpt(w.Decision), w.Binding, w.Timestamp, w.Duration, w.ErrorCode, w.Reason})
	})
}
func (r CrashReconcileReport) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), pc.CrashRepWire{ScannedLocks: pc.SomeOpt(r.s.ScannedLocks), LiveLocksSkipped: pc.SomeOpt(r.s.LiveLocksSkipped), DeadLocksClaimed: pc.SomeOpt(r.s.DeadLocksClaimed), AbortedOperations: r.s.AbortedOperations})
}
func (r *CrashReconcileReport) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "scanned_locks/live_locks_skipped/dead_locks_claimed", func(w pc.CrashRepWire) bool {
		return w.ScannedLocks.IsSome() && w.LiveLocksSkipped.IsSome() && w.DeadLocksClaimed.IsSome()
	}, func(w pc.CrashRepWire) (CrashReconcileReport, error) {
		return NewCrashReconcileReport(CrashReconcileReportSpec{pc.UnwrapOpt(w.ScannedLocks), pc.UnwrapOpt(w.LiveLocksSkipped), pc.UnwrapOpt(w.DeadLocksClaimed), w.AbortedOperations})
	})
}
func (i LocalIdentityInfo) MarshalJSONTo(e jEnc) error      { return enc(e, i.IsValid(), i.s) }
func (i *LocalIdentityInfo) UnmarshalJSONFrom(c jDec) error { return dec(i, c, NewLocalIdentityInfo) }
func (s TerminalSize) MarshalJSONTo(e jEnc) error {
	return encE(e, s.IsValid(), ErrInvalidTTYSize, pc.TermSizeWire{Cols: s.cols, Rows: s.rows})
}
func (s *TerminalSize) UnmarshalJSONFrom(c jDec) error {
	return decE(s, c, ErrInvalidTTYSize, func(w pc.TermSizeWire) (TerminalSize, error) { return NewTerminalSize(w.Cols, w.Rows) })
}
func (p ProcessSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, p.IsValid(), ProcessSpecInput{p.command, p.args, p.workDir, p.Env(), p.timeout, pc.SomeOpt(p.maxOutputBytes)})
}
func (p *ProcessSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(p, c, ErrInvalidArgument, "max_output_bytes", func(w ProcessSpecInput) bool { return w.MaxOutputBytes.IsSome() }, NewProcessSpec)
}
func (r SecretPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), SecretPromptRequestSpec{Title: r.core.Title, Prompt: r.core.Prompt, Subject: r.core.Subject, AllowEmpty: r.core.AllowEmpty, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *SecretPromptRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewSecretPromptRequest)
}
func (r ConfirmRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), ConfirmRequestSpec{Title: r.core.Title, Message: r.core.Prompt, Subject: r.core.Subject, Risk: r.risk, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *ConfirmRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewConfirmRequest) }
func (r TextPromptRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), TextPromptRequestSpec{Title: r.core.Title, Prompt: r.core.Prompt, Subject: r.core.Subject, AllowEmpty: r.core.AllowEmpty, TitleMessage: r.core.TitleMsg, BodyMessage: r.core.BodyMsg})
}
func (r *TextPromptRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewTextPromptRequest) }
func (r ApprovalDecisionResponse) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), pc.ApprovalRespWire{Verdict: pc.SomeOpt(r.verdict), EnvelopeDigest: r.envelopeDigest, Comment: r.comment})
}
func (r *ApprovalDecisionResponse) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "verdict", func(w pc.ApprovalRespWire) bool { return w.Verdict.IsSome() }, func(w pc.ApprovalRespWire) (ApprovalDecisionResponse, error) {
		return NewApprovalDecisionResponse(pc.UnwrapOpt(w.Verdict), w.EnvelopeDigest, w.Comment)
	})
}
