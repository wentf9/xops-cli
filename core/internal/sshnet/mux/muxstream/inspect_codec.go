package muxstream

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// XOps v4 扩展能力协商键、只读状态查询（D2）与子系统启动（C1）线缆常量。
const (
	// ExtXOpsStreamMuxCaps 在 MUX_MSG_HELLO 中通告扩展能力清单，保持与 v1 xops-stream-mux@xops.dev="1" 向后兼容。
	ExtXOpsStreamMuxCaps = "xops-stream-mux-caps@xops.dev"
	// ExtXOpsForwardAgent 在 MUX_MSG_HELLO 中通告 Master 的 Agent 转发兼容策略（非机密状态与路径规格）。
	ExtXOpsForwardAgent = "xops-forward-agent@xops.dev"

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

// XOpsCaps 表示经 MUX_MSG_HELLO 协商确认的 xops-stream-mux@xops.dev 协议扩展能力位掩码。
type XOpsCaps uint32

const (
	CapXOpsStreamMux    XOpsCaps = 1 << iota // v1 基础流式多路复用
	CapXOpsTUNFramed                         // A1-mux XOpsCOpenTUN 长度前缀单包帧
	CapXOpsSubsystem                         // C1 SessMsgStartSubsystem 子系统启动帧
	CapXOpsForwardAgent                      // A2 会话帧携带 ForwardAgent 扩展与兼容性核验
	CapXOpsInspect                           // D2 XOpsCQueryConnInfo / XOpsCQueryChannels 只读查询
	CapXOpsFwdExt                            // A3 -D Unix 与 -R 反向动态转发控制编解码

	// AllXOpsCaps 汇总当前版本完整支持的 xops-stream-mux 能力位。
	AllXOpsCaps = CapXOpsStreamMux | CapXOpsTUNFramed | CapXOpsSubsystem | CapXOpsForwardAgent | CapXOpsInspect | CapXOpsFwdExt
)

// Has 报告能力掩码 c 是否完整包含指定能力位 flag。
func (c XOpsCaps) Has(flag XOpsCaps) bool { return flag != 0 && (c&flag) == flag }

// FormatXOpsCaps 将扩展能力位序列化为确定性逗号分隔 ASCII 令牌清单（不含基础 v1 标记）。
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

// ParseXOpsCaps 从 MUX_MSG_HELLO 扩展表解析生效的 xops-stream-mux 能力掩码；
// 旧版仅通告 xops-stream-mux@xops.dev="1" 时仅置位 CapXOpsStreamMux，未知令牌安全忽略。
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

// WriteHelloEx 发送 PROTOCOL.mux v4 MUX_MSG_HELLO，支持显式控制扩展能力位与额外非机密扩展键值对。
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

// EncodeForwardAgentOpt 将会话启动帧中的可选 ForwardAgent 规格追加至线缆负载尾部。
func EncodeForwardAgentOpt(dst []byte, opt algebraic.Option[inventory.AgentSpec]) []byte {
	if ag, ok := opt.Get(); ok && ag.IsValid() {
		return AppendStr(AppendU32(dst, 1), ag.String())
	}
	return AppendU32(dst, 0)
}

// DecodeForwardAgentOpt 解码会话启动帧尾部可选 ForwardAgent 规格；
// 面对不携带尾部字段的旧版 v1 客户端返回 None 以保持向后兼容，非法值严格失败关闭。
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

// IsDefaultAgentSpec 报告 AgentSpec 是否为默认代理关键字（"default" / "SSH_AUTH_SOCK" / "$SSH_AUTH_SOCK"，大小写不敏感）。
func IsDefaultAgentSpec(spec inventory.AgentSpec) bool {
	if !spec.IsValid() {
		return false
	}
	raw := strings.TrimSpace(spec.String())
	return strings.EqualFold(raw, "default") ||
		strings.EqualFold(raw, "SSH_AUTH_SOCK") ||
		strings.EqualFold(raw, "$SSH_AUTH_SOCK")
}

// IsDisabledAgentSpec 报告 AgentSpec 是否为禁用占位关键字（"none"，大小写不敏感）。
func IsDisabledAgentSpec(spec inventory.AgentSpec) bool {
	if !spec.IsValid() {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(spec.String()), "none")
}

// IsValidSubsystemName 校验 RFC 4254 SSH 子系统名称非空、有界、合法 UTF-8 且不含空白与控制字符。
func IsValidSubsystemName(name string) bool {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// EncodeConnInfoReply 使用确定性 json/v2 将 ports.MuxConnInfo 编码为 XOpsSConnInfo 应答帧负载。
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

// DecodeConnInfoReply 解码并严格校验 XOpsSConnInfo 应答帧负载。
func DecodeConnInfoReply(body []byte, wantReqID uint32) (ports.MuxConnInfo, error) {
	rd := NewReader(body)
	gotID, e1 := rd.ReadUint32()
	raw, e2 := rd.ReadBytes()
	if err := FirstErr(e1, e2); err != nil || gotID != wantReqID {
		return ZeroVal[ports.MuxConnInfo](), ports.ErrCorruptData
	}
	var info ports.MuxConnInfo
	if err := jsonv2.Unmarshal(raw, &info); err != nil || !info.IsValid() {
		return ZeroVal[ports.MuxConnInfo](), ports.ErrCorruptData
	}
	return info, nil
}

// EncodeChannelsReply 使用确定性 json/v2 将 ports.ActiveChannelSnapshot 编码为 XOpsSChannels 应答帧负载。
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

// DecodeChannelsReply 解码并严格校验 XOpsSChannels 应答帧负载。
func DecodeChannelsReply(body []byte, wantReqID uint32) (ports.ActiveChannelSnapshot, error) {
	rd := NewReader(body)
	gotID, e1 := rd.ReadUint32()
	raw, e2 := rd.ReadBytes()
	if err := FirstErr(e1, e2); err != nil || gotID != wantReqID {
		return ZeroVal[ports.ActiveChannelSnapshot](), ports.ErrCorruptData
	}
	var snap ports.ActiveChannelSnapshot
	if err := jsonv2.Unmarshal(raw, &snap); err != nil || !snap.IsValid() {
		return ZeroVal[ports.ActiveChannelSnapshot](), ports.ErrCorruptData
	}
	return snap, nil
}

// SessionAgentResolver 定义服务端在启动复用会话前对乘客 ForwardAgent 请求执行策略校验与裁剪的可选回调。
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
