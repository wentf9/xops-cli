package portscheck

import (
	"encoding/json/jsontext"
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

// ProxyRouteWire 包装封闭和类型 option.ProxyRoute 的 json/v2 编解码桥接。
type ProxyRouteWire struct{ R option.ProxyRoute }

// IsZero 判断代理路由是否为空或 ProxyUnset（支撑 json omitzero）。
func (p ProxyRouteWire) IsZero() bool {
	return p.R == nil || option.EqualProxyRoute(p.R, option.NewProxyUnset())
}

// MarshalJSONTo 委托 option.MarshalProxyRouteTo 编码代理路由。
func (p ProxyRouteWire) MarshalJSONTo(e *jsontext.Encoder) error {
	return option.MarshalProxyRouteTo(e, p.R)
}

// UnmarshalJSONFrom 委托 option.UnmarshalProxyRouteFrom 解码代理路由。
func (p *ProxyRouteWire) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	r, err := option.UnmarshalProxyRouteFrom(d)
	p.R = PickIf[option.ProxyRoute](err == nil, r, nil)
	return err
}

// 本组结构体为 core/ports 值对象提供严格的 json/v2 线缆 DTO 定义（零裸 time.Duration）。
type (
	DurWire[Rev any] struct {
		Status   fsm.DurabilityStatus  `json:"status"`
		Revision algebraic.Option[Rev] `json:"revision,omitzero"`
		Detail   string                `json:"detail,omitzero"`
	}
	VHostWire struct {
		Alias      string                             `json:"alias"`
		SourceFile string                             `json:"source_file,omitzero"`
		Endpoint   algebraic.Option[netaddr.Endpoint] `json:"endpoint,omitzero"`
		User       algebraic.Option[option.Username]  `json:"user,omitzero"`
		Proxy      ProxyRouteWire                     `json:"proxy,omitzero"`
		Layer      option.OptionLayer                 `json:"layer,omitzero"`
	}
	LimWire struct {
		MaxBytes int64 `json:"max_bytes"`
	}
	SSHFPWire struct {
		Algorithm       uint8                  `json:"algorithm"`
		FingerprintType uint8                  `json:"fingerprint_type"`
		DigestB64       string                 `json:"digest_b64"`
		Authenticated   algebraic.Option[bool] `json:"authenticated"`
	}
	PubKeyWire struct {
		Algorithm   string                   `json:"algorithm"`
		Fingerprint inventory.KeyFingerprint `json:"fingerprint"`
		WireBlobB64 string                   `json:"wire_blob_b64"`
		Comment     string                   `json:"comment,omitzero"`
	}
	PTYWire[Size any] struct {
		Term string `json:"term"`
		Size Size   `json:"size"`
	}
	FwdWire[Dir, Kind, TUN any] struct {
		Direction  Dir                   `json:"direction"`
		BindKind   Kind                  `json:"bind_kind,omitzero"`
		BindAddr   string                `json:"bind_addr,omitzero"`
		TargetKind Kind                  `json:"target_kind,omitzero"`
		TargetAddr string                `json:"target_addr,omitzero"`
		TUN        algebraic.Option[TUN] `json:"tun,omitzero"`
	}
	TUNWire[Mode any] struct {
		Mode       Mode                     `json:"mode"`
		LocalUnit  algebraic.Option[uint32] `json:"local_unit"`
		RemoteUnit algebraic.Option[uint32] `json:"remote_unit"`
	}
	MuxRespWire struct {
		Alive     algebraic.Option[bool] `json:"alive"`
		MasterPID uint32                 `json:"master_pid,omitzero"`
		Detail    string                 `json:"detail,omitzero"`
	}
	AnchorWire[FileType any] struct {
		FileType  FileType `json:"file_type"`
		HasDevIno bool     `json:"has_dev_ino,omitzero"`
		Dev       uint64   `json:"dev,omitzero"`
		Ino       uint64   `json:"ino,omitzero"`
	}
	RemoteStatWire[Anchor any] struct {
		Path    pathalg.RemotePath          `json:"path"`
		Size    algebraic.Option[int64]     `json:"size"`
		Mode    algebraic.Option[uint32]    `json:"mode"`
		ModTime algebraic.Option[time.Time] `json:"mod_time,omitzero"`
		Anchor  Anchor                      `json:"anchor"`
	}
	RemoteDirWire[FileType any] struct {
		Name     pathalg.RemoteName          `json:"name"`
		FileType FileType                    `json:"file_type"`
		Size     algebraic.Option[int64]     `json:"size"`
		Mode     algebraic.Option[uint32]    `json:"mode"`
		ModTime  algebraic.Option[time.Time] `json:"mod_time,omitzero"`
	}
	RemoteRenameWire[Anchor any] struct {
		ExpectedAnchor algebraic.Option[Anchor] `json:"expected_anchor,omitzero"`
		NoClobber      algebraic.Option[bool]   `json:"no_clobber"`
	}
	AuditWire[PID, Phase, Out any] struct {
		ProcessID   PID                                     `json:"process_id"`
		TraceID     security.TraceID                        `json:"trace_id"`
		OperationID security.OperationID                    `json:"operation_id"`
		Phase       Phase                                   `json:"phase"`
		Outcome     Out                                     `json:"outcome"`
		Risk        security.RiskLevel                      `json:"risk"`
		Decision    algebraic.Option[security.DecisionKind] `json:"decision"`
		Binding     security.OperationBinding               `json:"binding"`
		Timestamp   time.Time                               `json:"timestamp"`
		Duration    algebraic.Option[algebraic.Duration]    `json:"duration,omitzero"`
		ErrorCode   string                                  `json:"error_code,omitzero"`
		Reason      string                                  `json:"reason,omitzero"`
	}
	CrashRepWire struct {
		ScannedLocks      algebraic.Option[int]  `json:"scanned_locks"`
		LiveLocksSkipped  algebraic.Option[int]  `json:"live_locks_skipped"`
		DeadLocksClaimed  algebraic.Option[int]  `json:"dead_locks_claimed"`
		AbortedOperations []security.OperationID `json:"aborted_operations,omitzero"`
	}
	TermSizeWire struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	ApprovalRespWire struct {
		Verdict        algebraic.Option[security.Verdict] `json:"verdict"`
		EnvelopeDigest security.Digest                    `json:"envelope_digest"`
		Comment        string                             `json:"comment,omitzero"`
	}
	MuxConnInfoWire struct {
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
	ActiveChannelWire[Fwd any] struct {
		ActiveSessions algebraic.Option[uint32] `json:"active_sessions"`
		Forwards       []Fwd                    `json:"forwards,omitzero"`
	}
)

// DecodeSSHFPWire 解码并校验 SSHFP 线缆载荷的必填字段与严格 Base64 摘要。
func DecodeSSHFPWire(w SSHFPWire, baseErr error) (algo, fpType uint8, digest []byte, auth bool, err error) {
	if !w.Authenticated.IsSome() {
		return 0, 0, nil, false, MissingField(baseErr, "authenticated")
	}
	dig, err := DecodeB64Strict(w.DigestB64, baseErr)
	if err != nil {
		return 0, 0, nil, false, err
	}
	return w.Algorithm, w.FingerprintType, dig, UnwrapOpt(w.Authenticated), nil
}

// DecodePubKeyWire 解码并校验公钥线缆载荷的严格 Base64 二进制块。
func DecodePubKeyWire(w PubKeyWire, baseErr error) ([]byte, error) {
	return DecodeB64Strict(w.WireBlobB64, baseErr)
}

// DecodeDurabilityWire 按 DurabilityStatus 变体分派校验并构造不可变持久化结果。
func DecodeDurabilityWire[Rev, Out any](
	w DurWire[Rev],
	errInvalid error,
	newCommitted func(Rev) (Out, error),
	newNotApplied func(string) (Out, error),
	newAppliedNotDurable func(algebraic.Option[Rev], string) (Out, error),
	newUnknown func(string) (Out, error),
) (Out, error) {
	switch w.Status {
	case fsm.DurabilityCommitted:
		if rev, okR := w.Revision.Get(); okR && w.Detail == "" {
			return newCommitted(rev)
		}
		return Zero[Out](), domi18n.EF(errInvalid, domi18n.KeyPortsDurabilitySpec, domi18n.Str("status", w.Status.String()))
	case fsm.DurabilityNotApplied, fsm.DurabilityOutcomeUnknown:
		if w.Revision.IsSome() {
			return Zero[Out](), domi18n.EF(errInvalid, domi18n.KeyPortsDurabilitySpec, domi18n.Str("status", w.Status.String()))
		}
		return PickIf(w.Status == fsm.DurabilityNotApplied, newNotApplied, newUnknown)(w.Detail)
	case fsm.DurabilityAppliedNotDurable:
		return newAppliedNotDurable(w.Revision, w.Detail)
	default:
		return Zero[Out](), MissingField(errInvalid, "status")
	}
}

// DecodeForwardWire 解码并校验非 TUN 与 TUN 两类隧道转发线缆载荷。
func DecodeForwardWire[Dir, Kind, TUN, Spec any](
	w FwdWire[Dir, Kind, TUN],
	isTUN, bindInvalid, targetInvalid bool,
	baseErr error,
	newTyped func(Dir, Kind, string, Kind, string) (Spec, error),
	newTUN func(TUN) (Spec, error),
	addrs func(Spec) (string, string),
) (Spec, error) {
	if !isTUN {
		return Need(!w.TUN.IsSome(), baseErr, "direction", func() (Spec, error) {
			return newTyped(w.Direction, w.BindKind, w.BindAddr, w.TargetKind, w.TargetAddr)
		})
	}
	tun, ok := w.TUN.Get()
	if !ok || !bindInvalid || !targetInvalid {
		return Zero[Spec](), domi18n.EF(baseErr, domi18n.KeyCommonJSONVariantInvalid, domi18n.Str("variant", "tun"))
	}
	spec, err := newTUN(tun)
	if err == nil {
		specBind, specTarget := addrs(spec)
		err = ValidateTUNWireConflict(w.BindAddr, w.TargetAddr, specBind, specTarget, baseErr)
	}
	return spec, err
}

// ValidateTUNWireConflict 核验 TUN 线缆载荷显式地址与规范化 TUN 名称不存在冲突。
func ValidateTUNWireConflict(wireBind, wireTarget, specBind, specTarget string, baseErr error) error {
	if (wireBind != "" && wireBind != specBind) || (wireTarget != "" && wireTarget != specTarget) {
		return domi18n.EF(baseErr, domi18n.KeyPortsTUNSpecConflict)
	}
	return nil
}
