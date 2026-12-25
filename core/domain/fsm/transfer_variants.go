package fsm

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type (
	//xops:opaque
	//xops:failclosed
	TransferDirection uint8
	//xops:opaque
	//xops:failclosed
	JournalVersion uint8
	//xops:opaque
	//xops:failclosed
	JournalRecordKind uint8
	//xops:opaque
	//xops:failclosed
	TransferStateKind uint8
	//xops:opaque
	//xops:failclosed
	TransferEffectKind uint8
	//xops:opaque
	//xops:failclosed
	TransferEventKind uint8
)

const (
	TransferDirectionInvalid TransferDirection = iota
	TransferDirectionUpload
	TransferDirectionDownload
)
const (
	JournalVersionInvalid JournalVersion = iota
	JournalVersionV1
	JournalVersionV2
)
const (
	JournalRecordInvalid JournalRecordKind = iota
	JournalRecordInit
	JournalRecordChunk
	JournalRecordVerified
	JournalRecordCommitStarted
	JournalRecordCommitted
	JournalRecordAborted
)
const (
	TransferKindInvalid TransferStateKind = iota
	TransferKindInitialized
	TransferKindStreaming
	TransferKindVerifying
	TransferKindCommitting
	TransferKindCommitted
	TransferKindAborted
	TransferKindUncertainCommit
)
const (
	transferInInvalid uint8 = iota
	transferInStart
	transferInChunk
	transferInVerifyResult
	transferInCommitResult
	transferInAbort
)
const (
	TransferEffectInvalid TransferEffectKind = iota
	TransferEffectWriteJournal
	TransferEffectVerifyFullDigest
	TransferEffectAtomicCommit
	TransferEffectCleanupStaging
)
const (
	TransferEventInvalid TransferEventKind = iota
	TransferEventStarted
	TransferEventChunkAccepted
	TransferEventStreamCompleted
	TransferEventDigestVerified
	TransferEventCommitStarted
	TransferEventCommitted
	TransferEventAborted
	TransferEventUncertainCommit
	TransferEventRecovered
)

//xops:opaque
//xops:failclosed
type TransferDest struct {
	direction TransferDirection
	remote    pathalg.RemotePath
	local     pathalg.LocalRootedDest
	valid     bool
}

func NewUploadDest(remote pathalg.RemotePath) (TransferDest, error) {
	if !remote.IsValid() {
		return TransferDest{}, fmt.Errorf("%w: remote_path is invalid", ErrInvalidContext)
	}
	return TransferDest{direction: TransferDirectionUpload, remote: remote, valid: true}, nil
}
func NewDownloadDest(local pathalg.LocalRootedDest) (TransferDest, error) {
	if !local.IsValid() {
		return TransferDest{}, fmt.Errorf("%w: local_dest is invalid", ErrInvalidContext)
	}
	return TransferDest{direction: TransferDirectionDownload, local: local, valid: true}, nil
}
func (d TransferDest) IsValid() bool {
	return d.valid && ((d.direction == TransferDirectionUpload && d.remote.IsValid() && d.local.IsZero()) ||
		(d.direction == TransferDirectionDownload && d.local.IsValid() && d.remote.IsZero()))
}
func (d TransferDest) IsZero() bool { return !d.IsValid() }
func (d TransferDest) Direction() TransferDirection {
	if !d.IsValid() {
		return TransferDirectionInvalid
	}
	return d.direction
}
func (d TransferDest) Remote() algebraic.Option[pathalg.RemotePath] {
	if d.IsValid() && d.direction == TransferDirectionUpload {
		return algebraic.Some(d.remote)
	}
	return algebraic.None[pathalg.RemotePath]()
}
func (d TransferDest) Local() algebraic.Option[pathalg.LocalRootedDest] {
	if d.IsValid() && d.direction == TransferDirectionDownload {
		return algebraic.Some(d.local)
	}
	return algebraic.None[pathalg.LocalRootedDest]()
}
func (d TransferDest) String() string {
	if !d.IsValid() {
		return ""
	}
	if d.direction == TransferDirectionUpload {
		return d.direction.String() + ":" + d.remote.String()
	}
	return d.direction.String() + ":" + d.local.String()
}
func (d TransferDest) Equal(o TransferDest) bool {
	if !d.IsValid() || !o.IsValid() || d.direction != o.direction {
		return false
	}
	if d.direction == TransferDirectionUpload {
		return d.remote.Equal(o.remote)
	}
	return d.local.Equal(o.local)
}
func (d TransferDest) writeCanonical(enc *canonicalEncoder) {
	if !d.IsValid() {
		enc.err = ErrInvalidJournal
		return
	}
	enc.writeUint8(uint8(d.direction))
	if d.direction == TransferDirectionUpload {
		enc.writeString(d.remote.String())
		return
	}
	enc.writeString(d.local.String())
}

type (
	TransferMetaSpec struct {
		TransferID     security.OperationID
		Dest           TransferDest
		TotalBytes     uint64
		ExpectedDigest algebraic.Option[security.Digest]
		JournalVersion JournalVersion
		Generation     uint64
	}
	//xops:opaque
	//xops:failclosed
	TransferMeta struct {
		transferID     security.OperationID
		dest           TransferDest
		totalBytes     uint64
		expectedDigest algebraic.Option[security.Digest]
		journalVersion JournalVersion
		generation     uint64
		valid          bool
	}
)

func NewTransferMeta(spec TransferMetaSpec) (TransferMeta, error) {
	if spec.TotalBytes > MaxTransferBytes {
		return TransferMeta{}, fmt.Errorf("%w: total_bytes size %d exceeds limit %d", ErrTransferSizeExceeded, spec.TotalBytes, MaxTransferBytes)
	}
	if d, ok := spec.ExpectedDigest.Get(); ok && !d.IsValid() {
		return TransferMeta{}, fmt.Errorf("%w: expected_digest is invalid", ErrInvalidContext)
	}
	if !spec.TransferID.IsValid() || !spec.Dest.IsValid() || !spec.JournalVersion.IsValid() || spec.Generation == 0 {
		return TransferMeta{}, fmt.Errorf("%w: transfer_meta is invalid", ErrInvalidContext)
	}
	return TransferMeta{spec.TransferID, spec.Dest, spec.TotalBytes, spec.ExpectedDigest, spec.JournalVersion, spec.Generation, true}, nil
}
func (m TransferMeta) IsValid() bool {
	d, hasD := m.expectedDigest.Get()
	return m.valid && m.transferID.IsValid() && m.dest.IsValid() && m.totalBytes <= MaxTransferBytes &&
		(!hasD || d.IsValid()) && m.journalVersion.IsValid() && m.generation > 0
}
func (m TransferMeta) TransferID() security.OperationID                  { return m.transferID }
func (m TransferMeta) Dest() TransferDest                                { return m.dest }
func (m TransferMeta) Direction() TransferDirection                      { return m.dest.Direction() }
func (m TransferMeta) TotalBytes() uint64                                { return algebraic.OrZero(m.IsValid(), m.totalBytes) }
func (m TransferMeta) ExpectedDigest() algebraic.Option[security.Digest] { return m.expectedDigest }
func (m TransferMeta) JournalVersion() JournalVersion                    { return m.journalVersion }
func (m TransferMeta) Generation() uint64                                { return algebraic.OrZero(m.IsValid(), m.generation) }

//xops:failclosed
type TransferState interface {
	sealedTransferState()
	rawMeta() TransferMeta
	rawKind() TransferStateKind
	rawReason() string
	rawProgress() (offset, chunks, nextSeq uint64)
	Kind() TransferStateKind
	IsValid() bool
	IsTerminal() bool
}

type sealedTransferMixin struct {
	meta       TransferMeta
	kind       TransferStateKind
	offset     uint64
	chunkCount uint64
	nextSeq    uint64
	lastDigest security.Digest
	reason     string
	valid      bool
}

func (*sealedTransferMixin) sealedTransferState()         {}
func (m *sealedTransferMixin) rawMeta() TransferMeta      { return m.meta }
func (m *sealedTransferMixin) rawKind() TransferStateKind { return m.kind }
func (m *sealedTransferMixin) rawReason() string          { return m.reason }
func (m *sealedTransferMixin) rawProgress() (uint64, uint64, uint64) {
	return m.offset, m.chunkCount, m.nextSeq
}
func tMix(m TransferMeta, k TransferStateKind, r string) sealedTransferMixin {
	return sealedTransferMixin{meta: m, kind: k, reason: r, valid: true}
}
func tProg(m TransferMeta, k TransferStateKind, off, chunks, seq uint64, dig security.Digest) sealedTransferMixin {
	return sealedTransferMixin{meta: m, kind: k, offset: off, chunkCount: chunks, nextSeq: seq, lastDigest: dig, valid: true}
}

type (
	//xops:opaque
	//xops:failclosed
	TransferInitialized struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferStreaming struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferVerifying struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferCommitting struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferCommitted struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferAborted struct{ sealedTransferMixin }
	//xops:opaque
	//xops:failclosed
	TransferUncertainCommit struct{ sealedTransferMixin }
)

func (m *sealedTransferMixin) okProg(minSeq uint64) bool {
	return m.valid && m.meta.IsValid() && m.nextSeq >= minSeq && m.lastDigest.IsValid()
}
func (s *TransferInitialized) IsValid() bool {
	return s != nil && s.valid && s.kind == TransferKindInitialized && s.meta.IsValid()
}
func (s *TransferStreaming) IsValid() bool {
	return s != nil && s.kind == TransferKindStreaming && s.okProg(2) && s.offset < s.meta.totalBytes
}
func (s *TransferVerifying) IsValid() bool {
	return s != nil && s.kind == TransferKindVerifying && s.okProg(2) && s.offset == s.meta.totalBytes
}
func (s *TransferCommitting) IsValid() bool {
	return s != nil && s.kind == TransferKindCommitting && s.okProg(4) && s.offset == s.meta.totalBytes
}
func (s *TransferCommitted) IsValid() bool {
	return s != nil && s.valid && s.kind == TransferKindCommitted && s.meta.IsValid()
}
func (s *TransferAborted) IsValid() bool {
	return s != nil && s.valid && s.kind == TransferKindAborted && s.meta.IsValid()
}
func (s *TransferUncertainCommit) IsValid() bool {
	return s != nil && s.valid && s.kind == TransferKindUncertainCommit && s.meta.IsValid()
}
func (s *TransferInitialized) Kind() TransferStateKind     { return tKind(s) }
func (s *TransferStreaming) Kind() TransferStateKind       { return tKind(s) }
func (s *TransferVerifying) Kind() TransferStateKind       { return tKind(s) }
func (s *TransferCommitting) Kind() TransferStateKind      { return tKind(s) }
func (s *TransferCommitted) Kind() TransferStateKind       { return tKind(s) }
func (s *TransferAborted) Kind() TransferStateKind         { return tKind(s) }
func (s *TransferUncertainCommit) Kind() TransferStateKind { return tKind(s) }
func (*TransferInitialized) IsTerminal() bool              { return false }
func (*TransferStreaming) IsTerminal() bool                { return false }
func (*TransferVerifying) IsTerminal() bool                { return false }
func (*TransferCommitting) IsTerminal() bool               { return false }
func (s *TransferCommitted) IsTerminal() bool              { return s.IsValid() }
func (s *TransferAborted) IsTerminal() bool                { return s.IsValid() }
func (s *TransferUncertainCommit) IsTerminal() bool        { return s.IsValid() }
func (s *TransferStreaming) Offset() uint64                { return tNum(s, 0) }
func (s *TransferStreaming) ChunkCount() uint64            { return tNum(s, 1) }
func (s *TransferStreaming) NextSeq() uint64               { return tNum(s, 2) }
func (s *TransferVerifying) ChunkCount() uint64            { return tNum(s, 1) }
func (s *TransferVerifying) NextSeq() uint64               { return tNum(s, 2) }
func (s *TransferAborted) Reason() string                  { return tText(s) }
func (s *TransferUncertainCommit) Reason() string          { return tText(s) }
func tKind(s TransferState) TransferStateKind {
	if s != nil && s.IsValid() {
		return s.rawKind()
	}
	return TransferKindInvalid
}
func tText(s TransferState) string {
	if s != nil && s.IsValid() {
		return s.rawReason()
	}
	return ""
}
func tNum(s TransferState, idx int) uint64 {
	if s == nil || !s.IsValid() {
		return 0
	}
	off, chunks, seq := s.rawProgress()
	return [3]uint64{off, chunks, seq}[idx]
}

func TransferMetaOf(state TransferState) TransferMeta {
	if state == nil || !state.IsValid() {
		return TransferMeta{}
	}
	return state.rawMeta()
}

type (
	//xops:opaque
	//xops:failclosed
	TransferInput struct {
		kind       uint8
		offset     uint64
		length     uint64
		digest     security.Digest
		ok         bool
		durability DurabilityStatus
		reason     string
		valid      bool
	}
	//xops:opaque
	//xops:failclosed
	TransferEffect struct {
		kind   TransferEffectKind
		record algebraic.Option[TransferJournalRecord]
		valid  bool
	}
	//xops:opaque
	//xops:failclosed
	TransferEvent struct {
		kind   TransferEventKind
		offset uint64
		detail string
		valid  bool
	}
)

func (i TransferInput) IsValid() bool {
	return i.valid && i.kind >= transferInStart && i.kind <= transferInAbort
}
func (e TransferEffect) IsValid() bool                                   { return e.valid && e.kind.IsValid() }
func (e TransferEffect) Kind() TransferEffectKind                        { return e.kind }
func (e TransferEffect) Record() algebraic.Option[TransferJournalRecord] { return e.record }
func (e TransferEvent) IsValid() bool                                    { return e.valid && e.kind.IsValid() }
func (e TransferEvent) IsZero() bool                                     { return !e.IsValid() }
func (e TransferEvent) Kind() TransferEventKind                          { return e.kind }
func (e TransferEvent) Offset() uint64                                   { return e.offset }
func (e TransferEvent) Detail() string                                   { return e.detail }
func (e TransferEvent) Equal(o TransferEvent) bool {
	return e.IsValid() && o.IsValid() && e.kind == o.kind && e.offset == o.offset && e.detail == o.detail
}
