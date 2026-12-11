package ports

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"io/fs"
)

type (
	jEnc = *jsontext.Encoder
	jDec = *jsontext.Decoder
)

func epErr[T portEnum](raw string, err error) (T, error) { return parseEnum[T](raw, err) }
func eaErr[T portEnum](b []byte, v T, e error) ([]byte, error) {
	return appendEnumText(b, v, e)
}
func euErr[T portEnum](dst *T, t []byte, err error) error {
	return unmarshalEnumText(dst, t, ErrNilReceiver, err)
}
func ep[T portEnum](s string) (T, error)           { return epErr[T](s, ErrInvalidArgument) }
func epA[T portEnum](s string) (T, error)          { return epErr[T](s, ErrInvalidAuditEntry) }
func ea[T portEnum](b []byte, v T) ([]byte, error) { return eaErr(b, v, ErrInvalidArgument) }
func eu[T portEnum](dst *T, t []byte) error        { return euErr(dst, t, ErrInvalidArgument) }
func enc[W any](e jEnc, ok bool, w W) error {
	return marshalValidJSON(e, ok, ErrInvalidArgument, ErrInvalidArgument, w)
}
func dec[T, W any](d *T, c jDec, fn func(W) (T, error)) error {
	return unmarshalJSONWithNullReject(d, c, ErrNilReceiver, ErrInvalidArgument, fn)
}
func encE[W any](e jEnc, ok bool, err error, w W) error {
	return marshalValidJSON(e, ok, ErrInvalidArgument, err, w)
}
func decE[T, W any](d *T, c jDec, err error, fn func(W) (T, error)) error {
	return unmarshalJSONWithNullReject(d, c, ErrNilReceiver, err, fn)
}
func decReq[T, W any](d *T, c jDec, err error, field string, ok func(W) bool, fn func(W) (T, error)) error {
	return unmarshalJSONReq(d, c, ErrNilReceiver, err, field, ok, fn)
}

func ParseLockMode(s string) (LockMode, error)         { return epErr[LockMode](s, ErrInvalidLockMode) }
func (m LockMode) IsValid() bool                       { return inEnumRange(m, LockShared, LockExclusive) }
func (m LockMode) IsZero() bool                        { return m == LockModeInvalid }
func (m LockMode) String() string                      { return lockModeName(m) }
func (m LockMode) AppendText(b []byte) ([]byte, error) { return eaErr(b, m, ErrInvalidLockMode) }
func (m LockMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *LockMode) UnmarshalText(t []byte) error       { return euErr(m, t, ErrInvalidLockMode) }
func ParseHostTrustStatus(s string) (HostTrustStatus, error) {
	return ep[HostTrustStatus](s)
}
func (s HostTrustStatus) IsValid() bool {
	return inEnumRange(s, HostTrustTrusted, HostTrustRevoked)
}
func (s HostTrustStatus) IsZero() bool                         { return s == HostTrustStatusInvalid }
func (s HostTrustStatus) String() string                       { return hostTrustStatusName(s) }
func (s HostTrustStatus) AppendText(b []byte) ([]byte, error)  { return ea(b, s) }
func (s HostTrustStatus) MarshalText() ([]byte, error)         { return s.AppendText(nil) }
func (s *HostTrustStatus) UnmarshalText(t []byte) error        { return eu(s, t) }
func ParseForwardDirection(s string) (ForwardDirection, error) { return ep[ForwardDirection](s) }
func (d ForwardDirection) IsValid() bool {
	return inEnumRange(d, ForwardLocal, ForwardTUN)
}
func (d ForwardDirection) IsZero() bool                        { return d == ForwardDirectionInvalid }
func (d ForwardDirection) String() string                      { return forwardDirectionName(d) }
func (d ForwardDirection) AppendText(b []byte) ([]byte, error) { return ea(b, d) }
func (d ForwardDirection) MarshalText() ([]byte, error)        { return d.AppendText(nil) }
func (d *ForwardDirection) UnmarshalText(t []byte) error       { return eu(d, t) }
func ParseForwardEndpointKind(s string) (ForwardEndpointKind, error) {
	return ep[ForwardEndpointKind](s)
}
func (k ForwardEndpointKind) IsValid() bool {
	return inEnumRange(k, ForwardEndpointTCP, ForwardEndpointUnix)
}
func (k ForwardEndpointKind) IsZero() bool                        { return k == ForwardEndpointInvalid }
func (k ForwardEndpointKind) String() string                      { return forwardEndpointKindName(k) }
func (k ForwardEndpointKind) AppendText(b []byte) ([]byte, error) { return ea(b, k) }
func (k ForwardEndpointKind) MarshalText() ([]byte, error)        { return k.AppendText(nil) }
func (k *ForwardEndpointKind) UnmarshalText(t []byte) error       { return eu(k, t) }
func ParseMuxControlAction(s string) (MuxControlAction, error)    { return ep[MuxControlAction](s) }
func (a MuxControlAction) IsValid() bool {
	return inEnumRange(a, MuxActionCheck, MuxActionChannels)
}
func (a MuxControlAction) IsZero() bool                        { return a == MuxActionInvalid }
func (a MuxControlAction) String() string                      { return muxControlActionName(a) }
func (a MuxControlAction) AppendText(b []byte) ([]byte, error) { return ea(b, a) }
func (a MuxControlAction) MarshalText() ([]byte, error)        { return a.AppendText(nil) }
func (a *MuxControlAction) UnmarshalText(t []byte) error       { return eu(a, t) }
func ParseRemoteFileType(s string) (RemoteFileType, error)     { return ep[RemoteFileType](s) }
func (t RemoteFileType) IsValid() bool {
	return inEnumRange(t, RemoteFileRegular, RemoteFileOther)
}
func (t RemoteFileType) IsZero() bool                        { return t == RemoteFileTypeInvalid }
func (t RemoteFileType) String() string                      { return remoteFileTypeName(t) }
func (t RemoteFileType) AppendText(b []byte) ([]byte, error) { return ea(b, t) }
func (t RemoteFileType) MarshalText() ([]byte, error)        { return t.AppendText(nil) }
func (t *RemoteFileType) UnmarshalText(b []byte) error       { return eu(t, b) }
func ParseAuditPhase(s string) (AuditPhase, error)           { return epA[AuditPhase](s) }
func (p AuditPhase) IsValid() bool {
	return inEnumRange(p, AuditPhaseDenied, AuditPhaseFinalized)
}
func (p AuditPhase) IsZero() bool                        { return p == AuditPhaseInvalid }
func (p AuditPhase) String() string                      { return auditPhaseName(p) }
func (p AuditPhase) AppendText(b []byte) ([]byte, error) { return eaErr(b, p, ErrInvalidAuditEntry) }
func (p AuditPhase) MarshalText() ([]byte, error)        { return p.AppendText(nil) }
func (p *AuditPhase) UnmarshalText(t []byte) error       { return euErr(p, t, ErrInvalidAuditEntry) }
func ParseAuditOutcome(s string) (AuditOutcome, error)   { return epA[AuditOutcome](s) }
func (o AuditOutcome) IsValid() bool {
	return inEnumRange(o, AuditOutcomePending, AuditOutcomeUnknown)
}
func (o AuditOutcome) IsZero() bool                        { return o == AuditOutcomeInvalid }
func (o AuditOutcome) String() string                      { return auditOutcomeName(o) }
func (o AuditOutcome) AppendText(b []byte) ([]byte, error) { return eaErr(b, o, ErrInvalidAuditEntry) }
func (o AuditOutcome) MarshalText() ([]byte, error)        { return o.AppendText(nil) }
func (o *AuditOutcome) UnmarshalText(t []byte) error       { return euErr(o, t, ErrInvalidAuditEntry) }
func ParseVaultState(s string) (VaultState, error)         { return ep[VaultState](s) }
func (s VaultState) IsValid() bool {
	return inEnumRange(s, VaultStateUninitialized, VaultStateUnlocked)
}
func (s VaultState) IsZero() bool                        { return s == VaultStateInvalid }
func (s VaultState) String() string                      { return vaultStateName(s) }
func (s VaultState) AppendText(b []byte) ([]byte, error) { return ea(b, s) }
func (s VaultState) MarshalText() ([]byte, error)        { return s.AppendText(nil) }
func (s *VaultState) UnmarshalText(t []byte) error       { return eu(s, t) }
func ParseTUNMode(s string) (TUNMode, error)             { return ep[TUNMode](s) }
func (m TUNMode) IsValid() bool {
	return inEnumRange(m, TUNModePointToPoint, TUNModeEthernet)
}
func (m TUNMode) IsZero() bool                        { return m == TUNModeInvalid }
func (m TUNMode) String() string                      { return tunModeName(m) }
func (m TUNMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m TUNMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *TUNMode) UnmarshalText(t []byte) error       { return eu(m, t) }

func (l ReadLimits) MarshalJSONTo(e jEnc) error {
	return encE(e, l.IsValid(), ErrInvalidReadLimits, limWire{MaxBytes: l.maxBytes})
}
func (l *ReadLimits) UnmarshalJSONFrom(c jDec) error {
	return decE(l, c, ErrInvalidReadLimits, func(w limWire) (ReadLimits, error) { return NewReadLimits(w.MaxBytes) })
}
func (s VaultStatus) MarshalJSONTo(e jEnc) error      { return enc(e, s.IsValid(), s.s) }
func (s *VaultStatus) UnmarshalJSONFrom(c jDec) error { return dec(s, c, NewVaultStatus) }
func (k PublicKeyInfo) MarshalJSONTo(e jEnc) error {
	return enc(e, k.IsValid(), pubKeyWire{Algorithm: k.s.Algorithm, Fingerprint: k.s.Fingerprint, WireBlobB64: base64.StdEncoding.EncodeToString(k.s.WireBlob), Comment: k.s.Comment})
}
func (k *PublicKeyInfo) UnmarshalJSONFrom(c jDec) error  { return dec(k, c, decodePubKeyWire) }
func (c HostTrustCheck) MarshalJSONTo(e jEnc) error      { return enc(e, c.IsValid(), c.s) }
func (c *HostTrustCheck) UnmarshalJSONFrom(d jDec) error { return dec(c, d, NewHostTrustCheck) }
func (p PTYRequest) MarshalJSONTo(e jEnc) error {
	return enc(e, p.IsValid(), ptyWire{Term: p.term, Size: p.size})
}
func (p *PTYRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(p, c, func(w ptyWire) (PTYRequest, error) { return NewPTYRequest(w.Term, w.Size) })
}
func (f ForwardSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, f.IsValid(), fwdWire{Direction: f.direction, BindKind: f.bindKind, BindAddr: f.bindAddr, TargetKind: f.targetKind, TargetAddr: f.targetAddr, TUN: f.tun})
}
func (f *ForwardSpec) UnmarshalJSONFrom(c jDec) error { return dec(f, c, decodeForwardWire) }
func (s TUNSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), tunWire{Mode: s.mode, LocalUnit: someOpt(s.localUnit), RemoteUnit: someOpt(s.remoteUnit)})
}
func (s *TUNSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "local_unit/remote_unit", func(w tunWire) bool { return w.LocalUnit.IsSome() && w.RemoteUnit.IsSome() }, func(w tunWire) (TUNSpec, error) {
		return NewTUNSpec(w.Mode, unwrapOpt(w.LocalUnit), unwrapOpt(w.RemoteUnit))
	})
}
func (o ForwardBindOptions) MarshalJSONTo(e jEnc) error      { return enc(e, o.IsValid(), o.s) }
func (o *ForwardBindOptions) UnmarshalJSONFrom(c jDec) error { return dec(o, c, NewForwardBindOptions) }
func (r PrivilegeRequest) MarshalJSONTo(e jEnc) error        { return enc(e, r.IsValid(), r.s) }
func (r *PrivilegeRequest) UnmarshalJSONFrom(c jDec) error   { return dec(r, c, NewPrivilegeRequest) }
func (r ShellProbeResult) MarshalJSONTo(e jEnc) error        { return enc(e, r.IsValid(), r.s) }
func (r *ShellProbeResult) UnmarshalJSONFrom(c jDec) error   { return dec(r, c, NewShellProbeResult) }
func (r MuxControlResponse) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), muxRespWire{Alive: someOpt(r.alive), MasterPID: r.masterPID, Detail: r.detail})
}
func (r *MuxControlResponse) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "alive", func(w muxRespWire) bool { return w.Alive.IsSome() }, func(w muxRespWire) (MuxControlResponse, error) {
		return NewMuxControlResponse(unwrapOpt(w.Alive), w.MasterPID, w.Detail)
	})
}
func (a RemoteFileAnchor) MarshalJSONTo(e jEnc) error {
	return enc(e, a.IsValid(), anchorWire{FileType: a.fileType, HasDevIno: a.hasDevIno, Dev: a.dev, Ino: a.ino})
}
func (a *RemoteFileAnchor) UnmarshalJSONFrom(c jDec) error {
	return dec(a, c, func(w anchorWire) (RemoteFileAnchor, error) {
		return NewRemoteFileAnchor(w.FileType, w.HasDevIno, w.Dev, w.Ino)
	})
}
func (s RemoteFileStat) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), remoteStatWire{Path: s.s.Path, Size: someOpt(s.s.Size), Mode: someOpt(uint32(s.s.Mode)), ModTime: optModTime(s.s.ModTime), Anchor: s.s.Anchor})
}
func (s *RemoteFileStat) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "size/mode", func(w remoteStatWire) bool { return w.Size.IsSome() && w.Mode.IsSome() }, func(w remoteStatWire) (RemoteFileStat, error) {
		return NewRemoteFileStat(RemoteFileStatSpec{w.Path, unwrapOpt(w.Size), fs.FileMode(unwrapOpt(w.Mode)), unwrapOpt(w.ModTime), w.Anchor})
	})
}
func (e RemoteDirEntry) MarshalJSONTo(x jEnc) error {
	return enc(x, e.IsValid(), remoteDirWire{Name: e.s.Name, FileType: e.s.FileType, Size: someOpt(e.s.Size), Mode: someOpt(uint32(e.s.Mode)), ModTime: optModTime(e.s.ModTime)})
}
func (e *RemoteDirEntry) UnmarshalJSONFrom(c jDec) error {
	return decReq(e, c, ErrInvalidArgument, "size/mode", func(w remoteDirWire) bool { return w.Size.IsSome() && w.Mode.IsSome() }, func(w remoteDirWire) (RemoteDirEntry, error) {
		return NewRemoteDirEntry(RemoteDirEntrySpec{w.Name, w.FileType, unwrapOpt(w.Size), fs.FileMode(unwrapOpt(w.Mode)), unwrapOpt(w.ModTime)})
	})
}
func (s RemoteWriteSpec) MarshalJSONTo(e jEnc) error      { return enc(e, s.IsValid(), s.in) }
func (s *RemoteWriteSpec) UnmarshalJSONFrom(c jDec) error { return dec(s, c, NewRemoteWriteSpec) }
func (s RemoteRenameSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), remoteRenameWire{ExpectedAnchor: s.in.ExpectedAnchor, NoClobber: someOpt(s.in.NoClobber)})
}
func (r *RemoteRenameSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "no_clobber", func(w remoteRenameWire) bool { return w.NoClobber.IsSome() }, func(w remoteRenameWire) (RemoteRenameSpec, error) {
		return NewRemoteRenameSpec(RemoteRenameSpecInput{w.ExpectedAnchor, unwrapOpt(w.NoClobber)})
	})
}
func (e AuditEntry) MarshalJSONTo(x jEnc) error {
	return encE(x, e.IsValid(), ErrInvalidAuditEntry, auditWire{
		ProcessID:   e.s.ProcessID,
		TraceID:     e.s.TraceID,
		OperationID: e.s.OperationID,
		Phase:       e.s.Phase,
		Outcome:     e.s.Outcome,
		Risk:        e.s.Risk,
		Decision:    someOpt(e.s.Decision),
		Binding:     e.s.Binding,
		Timestamp:   e.s.Timestamp.UTC(),
		Duration:    e.s.Duration,
		ErrorCode:   e.s.ErrorCode,
		Reason:      e.s.Reason,
		Summary:     e.s.Summary,
		Command:     e.s.Command,
	})
}
func (e *AuditEntry) UnmarshalJSONFrom(c jDec) error {
	return decReq(e, c, ErrInvalidAuditEntry, "decision", func(w auditWire) bool { return w.Decision.IsSome() }, func(w auditWire) (AuditEntry, error) {
		return NewAuditEntry(AuditEntrySpec{
			w.ProcessID,
			w.TraceID,
			w.OperationID,
			w.Phase,
			w.Outcome,
			w.Risk,
			unwrapOpt(w.Decision),
			w.Binding,
			w.Timestamp,
			w.Duration,
			w.ErrorCode,
			w.Reason,
			w.Summary,
			w.Command,
		})
	})
}
func (r CrashReconcileReport) MarshalJSONTo(e jEnc) error {
	return enc(e, r.IsValid(), crashRepWire{
		ScannedLocks:      someOpt(r.s.ScannedLocks),
		LiveLocksSkipped:  someOpt(r.s.LiveLocksSkipped),
		DeadLocksClaimed:  someOpt(r.s.DeadLocksClaimed),
		AbortedOperations: r.s.AbortedOperations,
	})
}
func (r *CrashReconcileReport) UnmarshalJSONFrom(c jDec) error {
	return decReq(r, c, ErrInvalidArgument, "scanned_locks/live_locks_skipped/dead_locks_claimed", func(w crashRepWire) bool {
		return w.ScannedLocks.IsSome() && w.LiveLocksSkipped.IsSome() && w.DeadLocksClaimed.IsSome()
	}, func(w crashRepWire) (CrashReconcileReport, error) {
		return NewCrashReconcileReport(CrashReconcileReportSpec{unwrapOpt(w.ScannedLocks), unwrapOpt(w.LiveLocksSkipped), unwrapOpt(w.DeadLocksClaimed), w.AbortedOperations})
	})
}
