package muxstream

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	ExtXOpsStreamMuxCaps = "xops-stream-mux-caps@xops.dev"
	ExtXOpsForwardAgent  = "xops-forward-agent@xops.dev"
	ExtXOpsForwardX11    = "xops-forward-x11@xops.dev"

	XOpsCQueryConnInfo uint32 = 0x7f00000a
	XOpsCQueryChannels uint32 = 0x7f00000b
	XOpsSConnInfo      uint32 = 0x7f800002
	XOpsSChannels      uint32 = 0x7f800003

	SessMsgStartSubsystem uint32 = 0x7f100008

	sessStartErrInvalid     uint32 = 0
	sessStartErrUnsupported uint32 = 1
	sessStartErrPermDenied  uint32 = 2
	sessStartErrClosed      uint32 = 3
)

type XOpsCaps uint32

const (
	CapXOpsStreamMux XOpsCaps = 1 << iota
	CapXOpsTUNFramed
	CapXOpsSubsystem
	CapXOpsForwardAgent
	CapXOpsInspect
	CapXOpsFwdExt
	CapXOpsForwardX11

	AllXOpsCaps = CapXOpsStreamMux | CapXOpsTUNFramed | CapXOpsSubsystem | CapXOpsForwardAgent | CapXOpsInspect | CapXOpsFwdExt | CapXOpsForwardX11
)

func (c XOpsCaps) Has(flag XOpsCaps) bool { return flag != 0 && (c&flag) == flag }

func FormatXOpsCaps(caps XOpsCaps) string {
	var tokens []string
	if caps.Has(CapXOpsTUNFramed) {
		tokens = append(tokens, "tun-framed")
	}
	if caps.Has(CapXOpsSubsystem) {
		tokens = append(tokens, "subsystem")
	}
	if caps.Has(CapXOpsForwardAgent) {
		tokens = append(tokens, "forward-agent")
	}
	if caps.Has(CapXOpsInspect) {
		tokens = append(tokens, "inspect")
	}
	if caps.Has(CapXOpsFwdExt) {
		tokens = append(tokens, "fwd-ext")
	}
	if caps.Has(CapXOpsForwardX11) {
		tokens = append(tokens, "forward-x11")
	}
	return strings.Join(tokens, ",")
}

func ParseXOpsCaps(exts map[string]string) XOpsCaps {
	if exts[ExtXOpsStreamMux] != "1" {
		return 0
	}
	caps := CapXOpsStreamMux
	raw := exts[ExtXOpsStreamMuxCaps]
	if raw == "" {
		return caps
	}
	for tok := range strings.SplitSeq(raw, ",") {
		switch strings.TrimSpace(tok) {
		case "tun-framed":
			caps |= CapXOpsTUNFramed
		case "subsystem":
			caps |= CapXOpsSubsystem
		case "forward-agent":
			caps |= CapXOpsForwardAgent
		case "inspect":
			caps |= CapXOpsInspect
		case "fwd-ext":
			caps |= CapXOpsFwdExt
		case "forward-x11":
			caps |= CapXOpsForwardX11
		}
	}
	return caps
}

func WriteHelloEx(w io.Writer, advertiseXOps bool, caps XOpsCaps, extraExts map[string]string) error {
	body := AppendU32(nil, ProtocolVersion)
	if advertiseXOps {
		body = AppendStr(AppendStr(body, ExtXOpsStreamMux), "1")
		if capStr := FormatXOpsCaps(caps); capStr != "" {
			body = AppendStr(AppendStr(body, ExtXOpsStreamMuxCaps), capStr)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(extraExts)) {
		if k == "" || k == ExtXOpsStreamMux || k == ExtXOpsStreamMuxCaps {
			continue
		}
		body = AppendStr(AppendStr(body, k), extraExts[k])
	}
	return WritePacket(w, MsgHello, body)
}

func EncodeForwardAgentOpt(dst []byte, opt algebraic.Option[inventory.AgentSpec]) []byte {
	if ag, ok := opt.Get(); ok && ag.IsValid() {
		return AppendStr(AppendU32(dst, 1), ag.String())
	}
	return AppendU32(dst, 0)
}

func DecodeForwardAgentOpt(rd *Reader) (algebraic.Option[inventory.AgentSpec], error) {
	if rd.Remaining() == 0 {
		return algebraic.None[inventory.AgentSpec](), nil
	}
	flag, err := rd.ReadUint32()
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), err
	}
	if flag == 0 {
		return algebraic.None[inventory.AgentSpec](), nil
	}
	if flag != 1 {
		return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "forward_agent_flag"), domi18n.Uint64("value", uint64(flag)))
	}
	raw, err := rd.ReadString()
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), err
	}
	spec, err := inventory.ParseAgentSpec(raw)
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	if IsDisabledAgentSpec(spec) {
		return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
	}
	return algebraic.Some(spec), nil
}

const (
	x11WireBitTrusted       uint32 = 1 << 0
	x11WireBitStrict        uint32 = 1 << 1
	x11WireBitHasDisplay    uint32 = 1 << 2
	x11WireBitHasXAuthority uint32 = 1 << 3
	x11WireBitHasXAuthLoc   uint32 = 1 << 4
	x11WireAllKnownBits            = x11WireBitTrusted | x11WireBitStrict | x11WireBitHasDisplay | x11WireBitHasXAuthority | x11WireBitHasXAuthLoc
)

func EncodeForwardX11Opt(dst []byte, opt algebraic.Option[ports.X11ForwardSpec]) []byte {
	sp, ok := opt.Get()
	if !ok || !sp.IsValid() {
		return AppendU32(dst, 0)
	}
	var bits uint32
	if sp.Trusted() {
		bits |= x11WireBitTrusted
	}
	if sp.Strict() {
		bits |= x11WireBitStrict
	}
	dispStr := ""
	if d, has := sp.Display().Get(); has {
		bits |= x11WireBitHasDisplay
		dispStr = d
	}
	xauthStr := ""
	if xa, has := sp.XAuthority().Get(); has {
		bits |= x11WireBitHasXAuthority
		xauthStr = xa.String()
	}
	xauthLocStr := ""
	if xl, has := sp.XAuthLocation().Get(); has {
		bits |= x11WireBitHasXAuthLoc
		xauthLocStr = xl.String()
	}
	timeoutSec := uint32(sp.Timeout().Std() / time.Second)
	dst = AppendU32(dst, 1)
	dst = AppendU32(dst, bits)
	dst = AppendU32(dst, timeoutSec)
	dst = AppendStr(dst, dispStr)
	dst = AppendStr(dst, xauthStr)
	dst = AppendStr(dst, xauthLocStr)
	return dst
}

func DecodeForwardX11Opt(rd *Reader) (algebraic.Option[ports.X11ForwardSpec], error) {
	if rd.Remaining() == 0 {
		return algebraic.None[ports.X11ForwardSpec](), nil
	}
	flag, err := rd.ReadUint32()
	if err != nil {
		return algebraic.None[ports.X11ForwardSpec](), err
	}
	if flag == 0 {
		return algebraic.None[ports.X11ForwardSpec](), nil
	}
	if flag != 1 {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "forward_x11_flag"), domi18n.Uint64("value", uint64(flag)))
	}
	bits, e1 := rd.ReadUint32()
	timeoutSec, e2 := rd.ReadUint32()
	dispStr, e3 := rd.ReadString()
	xauthStr, e4 := rd.ReadString()
	xauthLocStr, e5 := rd.ReadString()
	if err := cmp.Or(e1, e2, e3, e4, e5); err != nil {
		return algebraic.None[ports.X11ForwardSpec](), err
	}
	return decodeForwardX11WireFields(bits, timeoutSec, dispStr, xauthStr, xauthLocStr)
}

func decodeForwardX11WireFields(bits, timeoutSec uint32, dispStr, xauthStr, xauthLocStr string) (algebraic.Option[ports.X11ForwardSpec], error) {
	if (bits &^ x11WireAllKnownBits) != 0 {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "forward_x11_bits"), domi18n.Uint64("value", uint64(bits)))
	}
	trusted := (bits & x11WireBitTrusted) != 0
	if trusted && timeoutSec != 0 {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "forward_x11_timeout"))
	}
	in := ports.X11ForwardSpecInput{
		Trusted: trusted,
		Strict:  (bits & x11WireBitStrict) != 0,
		Timeout: algebraic.FromStdDuration(time.Duration(timeoutSec) * time.Second),
	}
	if (bits & x11WireBitHasDisplay) != 0 {
		in.Display = algebraic.Some(dispStr)
	} else if dispStr != "" {
		return algebraic.None[ports.X11ForwardSpec](), ports.ErrCorruptData
	}
	if (bits & x11WireBitHasXAuthority) != 0 {
		xa, err := pathalg.ParseLocalSourcePath(xauthStr)
		if err != nil {
			return algebraic.None[ports.X11ForwardSpec](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
		in.XAuthority = algebraic.Some(xa)
	} else if xauthStr != "" {
		return algebraic.None[ports.X11ForwardSpec](), ports.ErrCorruptData
	}
	if (bits & x11WireBitHasXAuthLoc) != 0 {
		xl, err := option.ParseXAuthLocation(xauthLocStr)
		if err != nil {
			return algebraic.None[ports.X11ForwardSpec](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
		in.XAuthLocation = algebraic.Some(xl)
	} else if xauthLocStr != "" {
		return algebraic.None[ports.X11ForwardSpec](), ports.ErrCorruptData
	}
	spec, err := ports.NewX11ForwardSpec(in)
	if err != nil {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return algebraic.Some(spec), nil
}

func IsDefaultAgentSpec(spec inventory.AgentSpec) bool { return spec.IsDefault() }

func IsDisabledAgentSpec(spec inventory.AgentSpec) bool { return spec.IsDisabled() }

func IsValidSubsystemName(name string) bool { return execution.IsValidSubsystemName(name) }

func EncodeConnInfoReply(reqID uint32, info ports.MuxConnInfo) ([]byte, error) {
	if !info.IsValid() {
		return nil, ports.ErrInvalidArgument
	}
	raw, err := jsonv2.Marshal(info, jsonv2.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return AppendBytes(AppendU32(nil, reqID), raw), nil
}

func DecodeConnInfoReply(body []byte, wantReqID uint32) (ports.MuxConnInfo, error) {
	rd := NewReader(body)
	gotID, e1 := rd.ReadUint32()
	raw, e2 := rd.ReadBytes()
	if err := cmp.Or(e1, e2); err != nil || gotID != wantReqID {
		return algebraic.Zero[ports.MuxConnInfo](), ports.ErrCorruptData
	}
	var info ports.MuxConnInfo
	if err := jsonv2.Unmarshal(raw, &info); err != nil || !info.IsValid() {
		return algebraic.Zero[ports.MuxConnInfo](), ports.ErrCorruptData
	}
	return info, nil
}

func EncodeChannelsReply(reqID uint32, snap ports.ActiveChannelSnapshot) ([]byte, error) {
	if !snap.IsValid() {
		return nil, ports.ErrInvalidArgument
	}
	raw, err := jsonv2.Marshal(snap, jsonv2.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return AppendBytes(AppendU32(nil, reqID), raw), nil
}

func DecodeChannelsReply(body []byte, wantReqID uint32) (ports.ActiveChannelSnapshot, error) {
	rd := NewReader(body)
	gotID, e1 := rd.ReadUint32()
	raw, e2 := rd.ReadBytes()
	if err := cmp.Or(e1, e2); err != nil || gotID != wantReqID {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), ports.ErrCorruptData
	}
	var snap ports.ActiveChannelSnapshot
	if err := jsonv2.Unmarshal(raw, &snap); err != nil || !snap.IsValid() {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), ports.ErrCorruptData
	}
	return snap, nil
}

type SessionAgentResolver func(requested algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error)

type SessionX11Resolver func(requested algebraic.Option[ports.X11ForwardSpec]) (algebraic.Option[ports.X11ForwardSpec], error)

func encodeSessionStartErrCode(err error) uint32 {
	switch {
	case errors.Is(err, ports.ErrUnsupported):
		return sessStartErrUnsupported
	case errors.Is(err, ports.ErrPermissionDenied):
		return sessStartErrPermDenied
	case errors.Is(err, ports.ErrClosed):
		return sessStartErrClosed
	default:
		return sessStartErrInvalid
	}
}

func mapSessionStartErrSentinel(code uint32, msg string) error {
	switch code {
	case sessStartErrUnsupported:
		return ports.ErrUnsupported
	case sessStartErrPermDenied:
		return ports.ErrPermissionDenied
	case sessStartErrClosed:
		return ports.ErrClosed
	default:
		if isUnsupportedMuxReason(msg) {
			return ports.ErrUnsupported
		}
		return ports.ErrInvalidArgument
	}
}

func isUnsupportedMuxReason(reason string) bool {
	low := strings.ToLower(reason)
	return strings.Contains(low, "unsupported") || strings.Contains(low, "not supported") || strings.Contains(low, "unknown request")
}
