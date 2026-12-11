package muxstream

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	ExtXOpsStreamMuxCaps = "xops-stream-mux-caps@xops.dev"
	ExtXOpsForwardAgent  = "xops-forward-agent@xops.dev"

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

	AllXOpsCaps = CapXOpsStreamMux | CapXOpsTUNFramed | CapXOpsSubsystem | CapXOpsForwardAgent | CapXOpsInspect | CapXOpsFwdExt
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
