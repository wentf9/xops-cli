package ports

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type (
	durWire struct {
		Status   fsm.DurabilityStatus       `json:"status"`
		Revision algebraic.Option[Revision] `json:"revision,omitzero"`
		Detail   string                     `json:"detail,omitzero"`
	}
	limWire struct {
		MaxBytes int64 `json:"max_bytes"`
	}
	sshfpWire struct {
		Algorithm       uint8                  `json:"algorithm"`
		FingerprintType uint8                  `json:"fingerprint_type"`
		DigestB64       string                 `json:"digest_b64"`
		Authenticated   algebraic.Option[bool] `json:"authenticated"`
	}
	pubKeyWire struct {
		Algorithm   string                   `json:"algorithm"`
		Fingerprint inventory.KeyFingerprint `json:"fingerprint"`
		WireBlobB64 string                   `json:"wire_blob_b64"`
		Comment     string                   `json:"comment,omitzero"`
	}
	ptyWire struct {
		Term string       `json:"term"`
		Size TerminalSize `json:"size"`
	}
	fwdWire struct {
		Direction  ForwardDirection          `json:"direction"`
		BindKind   ForwardEndpointKind       `json:"bind_kind,omitzero"`
		BindAddr   string                    `json:"bind_addr,omitzero"`
		TargetKind ForwardEndpointKind       `json:"target_kind,omitzero"`
		TargetAddr string                    `json:"target_addr,omitzero"`
		TUN        algebraic.Option[TUNSpec] `json:"tun,omitzero"`
	}
	tunWire struct {
		Mode       TUNMode                  `json:"mode"`
		LocalUnit  algebraic.Option[uint32] `json:"local_unit"`
		RemoteUnit algebraic.Option[uint32] `json:"remote_unit"`
	}
	muxRespWire struct {
		Alive     algebraic.Option[bool] `json:"alive"`
		MasterPID uint32                 `json:"master_pid,omitzero"`
		Detail    string                 `json:"detail,omitzero"`
	}
	anchorWire struct {
		FileType  RemoteFileType `json:"file_type"`
		HasDevIno bool           `json:"has_dev_ino,omitzero"`
		Dev       uint64         `json:"dev,omitzero"`
		Ino       uint64         `json:"ino,omitzero"`
	}
	remoteStatWire struct {
		Path    pathalg.RemotePath          `json:"path"`
		Size    algebraic.Option[int64]     `json:"size"`
		Mode    algebraic.Option[uint32]    `json:"mode"`
		ModTime algebraic.Option[time.Time] `json:"mod_time,omitzero"`
		Anchor  RemoteFileAnchor            `json:"anchor"`
	}
	remoteDirWire struct {
		Name     pathalg.RemoteName          `json:"name"`
		FileType RemoteFileType              `json:"file_type"`
		Size     algebraic.Option[int64]     `json:"size"`
		Mode     algebraic.Option[uint32]    `json:"mode"`
		ModTime  algebraic.Option[time.Time] `json:"mod_time,omitzero"`
	}
	remoteRenameWire struct {
		ExpectedAnchor algebraic.Option[RemoteFileAnchor] `json:"expected_anchor,omitzero"`
		NoClobber      algebraic.Option[bool]             `json:"no_clobber"`
	}
	auditWire struct {
		ProcessID   ProcessInstanceID                       `json:"process_id"`
		TraceID     security.TraceID                        `json:"trace_id"`
		OperationID security.OperationID                    `json:"operation_id"`
		Phase       AuditPhase                              `json:"phase"`
		Outcome     AuditOutcome                            `json:"outcome"`
		Risk        security.RiskLevel                      `json:"risk"`
		Decision    algebraic.Option[security.DecisionKind] `json:"decision"`
		Binding     security.OperationBinding               `json:"binding"`
		Timestamp   time.Time                               `json:"timestamp"`
		Duration    algebraic.Option[algebraic.Duration]    `json:"duration,omitzero"`
		ErrorCode   string                                  `json:"error_code,omitzero"`
		Reason      string                                  `json:"reason,omitzero"`
		Summary     string                                  `json:"summary,omitzero"`
		Command     string                                  `json:"command,omitzero"`
	}
	crashRepWire struct {
		ScannedLocks      algebraic.Option[int]  `json:"scanned_locks"`
		LiveLocksSkipped  algebraic.Option[int]  `json:"live_locks_skipped"`
		DeadLocksClaimed  algebraic.Option[int]  `json:"dead_locks_claimed"`
		AbortedOperations []security.OperationID `json:"aborted_operations,omitzero"`
	}
	termSizeWire struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	approvalRespWire struct {
		Decision       algebraic.Option[ApprovalDecisionKind] `json:"decision"`
		EnvelopeDigest security.Digest                        `json:"envelope_digest"`
		Channel        algebraic.Option[ApprovalChannel]      `json:"channel"`
		Comment        string                                 `json:"comment,omitzero"`
	}
	muxConnInfoWire struct {
		MasterPID        uint32                                      `json:"master_pid"`
		Endpoint         netaddr.Endpoint                            `json:"endpoint"`
		User             algebraic.Option[option.Username]           `json:"user,omitzero"`
		HopCount         uint32                                      `json:"hop_count"`
		HopDigest        plan.HopDigest                              `json:"hop_digest"`
		Uptime           algebraic.Option[algebraic.Duration]        `json:"uptime"`
		Idle             algebraic.Option[algebraic.Duration]        `json:"idle"`
		Persist          algebraic.Option[option.ControlPersistSpec] `json:"persist,omitzero"`
		PersistRemaining algebraic.Option[algebraic.Duration]        `json:"persist_remaining,omitzero"`
	}
	activeChannelWire struct {
		ActiveSessions algebraic.Option[uint32] `json:"active_sessions"`
		Forwards       []ActiveForwardSnapshot  `json:"forwards,omitzero"`
	}
)

func decodeSSHFPWire(w sshfpWire) (SSHFPRecord, error) {
	if !w.Authenticated.IsSome() {
		return SSHFPRecord{}, missingField(ErrInvalidArgument, "authenticated")
	}
	dig, err := decodeB64Strict(w.DigestB64, ErrInvalidArgument)
	if err != nil {
		return SSHFPRecord{}, err
	}
	return NewSSHFPRecord(SSHFPRecordSpec{
		Algorithm:       w.Algorithm,
		FingerprintType: w.FingerprintType,
		Digest:          dig,
		Authenticated:   unwrapOpt(w.Authenticated),
	})
}

func decodePubKeyWire(w pubKeyWire) (PublicKeyInfo, error) {
	blob, err := decodeB64Strict(w.WireBlobB64, ErrInvalidArgument)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return NewPublicKeyInfo(PublicKeyInfoSpec{w.Algorithm, w.Fingerprint, blob, w.Comment})
}

func decodeDurabilityWire(w durWire) (DurabilityOutcome, error) {
	switch w.Status {
	case fsm.DurabilityCommitted:
		if rev, okR := w.Revision.Get(); okR && w.Detail == "" {
			return NewDurabilityCommitted(rev)
		}
		return DurabilityOutcome{}, domi18n.EF(ErrInvalidDurability, domi18n.KeyPortsDurabilitySpec, domi18n.Str("status", w.Status.String()))
	case fsm.DurabilityNotApplied, fsm.DurabilityOutcomeUnknown:
		if w.Revision.IsSome() {
			return DurabilityOutcome{}, domi18n.EF(ErrInvalidDurability, domi18n.KeyPortsDurabilitySpec, domi18n.Str("status", w.Status.String()))
		}
		if w.Status == fsm.DurabilityNotApplied {
			return NewDurabilityNotApplied(w.Detail)
		}
		return NewDurabilityOutcomeUnknown(w.Detail)
	case fsm.DurabilityAppliedNotDurable:
		return NewDurabilityAppliedNotDurable(w.Revision, w.Detail)
	default:
		return DurabilityOutcome{}, missingField(ErrInvalidDurability, "status")
	}
}

func decodeForwardWire(w fwdWire) (ForwardSpec, error) {
	if w.Direction != ForwardTUN {
		return needField(!w.TUN.IsSome(), ErrInvalidArgument, "direction", func() (ForwardSpec, error) {
			return NewTypedForwardSpec(w.Direction, w.BindKind, w.BindAddr, w.TargetKind, w.TargetAddr)
		})
	}
	tun, ok := w.TUN.Get()
	if !ok || w.BindKind != ForwardEndpointInvalid || w.TargetKind != ForwardEndpointInvalid {
		return ForwardSpec{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "tun"))
	}
	spec, err := NewForwardTUNSpec(tun)
	if err == nil {
		err = validateTUNWireConflict(w.BindAddr, w.TargetAddr, spec.BindAddr(), spec.TargetAddr())
	}
	return spec, err
}

func validateTUNWireConflict(wireBind, wireTarget, specBind, specTarget string) error {
	if (wireBind != "" && wireBind != specBind) || (wireTarget != "" && wireTarget != specTarget) {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyPortsTUNSpecConflict)
	}
	return nil
}
