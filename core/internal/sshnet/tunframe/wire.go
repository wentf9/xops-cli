package tunframe

import (
	"encoding/binary"
	"errors"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenSSH tun@openssh.com L3 线缆协议常量（ADR-019 §2.3 A1）：
// 远端线缆帧严格使用 4 字节大端 OpenBSD 地址族号（AF_INET=2, AF_INET6=24），
// 单帧总负载（4B AF + 完整裸 IPv4/IPv6 包）受 32768 字节硬上限约束。
const (
	OpenSSHAFInet       uint32 = 2
	OpenSSHAFInet6      uint32 = 24
	MinWirePayloadBytes        = 4
	MaxWirePayloadBytes        = 32768
	MaxIPPacketBytes           = MaxWirePayloadBytes - MinWirePayloadBytes

	ipv4MinHeaderBytes = 20
	ipv6HeaderBytes    = 40
)

// ValidateLocalIPPacket 严格校验单个完整裸 IPv4/IPv6 包并求得对应 OpenBSD 地址族号。
// 校验规则：
//   - IPv4（ver==4）：len>=20、ihl>=5、totalLen>=ihl*4 且 totalLen==len(pkt)；
//   - IPv6（ver==6）：len>=40、严禁 payloadLen==0（拒绝 jumbogram）且 40+payloadLen==len(pkt)；
//   - 总帧长 4+len(pkt) <= MaxWirePayloadBytes (32768)。
func ValidateLocalIPPacket(pkt []byte) (af uint32, reason string, ok bool) {
	if len(pkt) == 0 {
		return 0, "empty", false
	}
	if MinWirePayloadBytes+len(pkt) > MaxWirePayloadBytes {
		return 0, "frame_size", false
	}
	switch pkt[0] >> 4 {
	case 4:
		return validateIPv4Packet(pkt)
	case 6:
		return validateIPv6Packet(pkt)
	default:
		return 0, "ip_version", false
	}
}

func validateIPv4Packet(pkt []byte) (uint32, string, bool) {
	if len(pkt) < ipv4MinHeaderBytes {
		return 0, "ipv4_truncated", false
	}
	ihl := int(pkt[0] & 0x0f)
	if ihl < 5 {
		return 0, "ipv4_ihl", false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl*4 || totalLen != len(pkt) {
		return 0, "ipv4_length", false
	}
	return OpenSSHAFInet, "", true
}

func validateIPv6Packet(pkt []byte) (uint32, string, bool) {
	if len(pkt) < ipv6HeaderBytes {
		return 0, "ipv6_truncated", false
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if payloadLen == 0 {
		return 0, "ipv6_jumbogram", false
	}
	if ipv6HeaderBytes+payloadLen != len(pkt) {
		return 0, "ipv6_length", false
	}
	return OpenSSHAFInet6, "", true
}

// ValidateWireFrame 严格校验已组装的单条 [4B big-endian OpenBSD AF][IP pkt] 线缆帧：
// 必须同时满足总长位于 [4, 32768]、AF 为 2 或 24、内层裸 IP 包合法且与 AF 精确一致，
// 否则立即 fail-closed 返回包装 ports.ErrCorruptData 的错误。
func ValidateWireFrame(frame []byte) error {
	if len(frame) < MinWirePayloadBytes {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "truncated"))
	}
	if len(frame) > MaxWirePayloadBytes {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "tun_frame"),
			domi18n.Int("size", len(frame)),
			domi18n.Int("limit", MaxWirePayloadBytes))
	}
	af := binary.BigEndian.Uint32(frame[:MinWirePayloadBytes])
	if af != OpenSSHAFInet && af != OpenSSHAFInet6 {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "af"))
	}
	gotAF, reason, ok := ValidateLocalIPPacket(frame[MinWirePayloadBytes:])
	if !ok {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", reason))
	}
	if gotAF != af {
		kind := "ipv4_header"
		if af == OpenSSHAFInet6 {
			kind = "ipv6_header"
		}
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", kind))
	}
	return nil
}

// EncodeWireFrame 将单个合法裸 IP 包编码为 [4B big-endian OpenBSD AF][IP pkt] 线缆帧；
// 若 dst 容量足够则原地复用以减少堆分配。
func EncodeWireFrame(dst, pkt []byte) ([]byte, string, bool) {
	af, reason, ok := ValidateLocalIPPacket(pkt)
	if !ok {
		return nil, reason, false
	}
	need := MinWirePayloadBytes + len(pkt)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	binary.BigEndian.PutUint32(dst[:MinWirePayloadBytes], af)
	copy(dst[MinWirePayloadBytes:], pkt)
	return dst, "", true
}

// ReadWireFrame 按 OpenSSH tun@openssh.com L3 状态机从字节流读取并校验下一条完整线缆帧，
// 返回指向 frameBuf 内的完整 [4B big-endian OpenBSD AF][IP pkt] 切片（零额外拷贝；frameBuf 长度须 >= MaxWirePayloadBytes）。
// 仅当在帧边界读取到 0 字节时返回 io.EOF；任何非法 AF、IP 版本/IHL/长度错误、IPv6 jumbogram、超限或帧内截断
// 均立即 fail-closed 返回包装 ports.ErrCorruptData 的错误（绝不包装 io.EOF）。
func ReadWireFrame(r io.Reader, frameBuf []byte) ([]byte, error) {
	if len(frameBuf) < MaxWirePayloadBytes {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tun_rx_buffer"))
	}
	if _, err := io.ReadFull(r, frameBuf[:MinWirePayloadBytes]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "truncated"))
		}
		return nil, err
	}
	switch binary.BigEndian.Uint32(frameBuf[:MinWirePayloadBytes]) {
	case OpenSSHAFInet:
		return readIPv4WireFrame(r, frameBuf)
	case OpenSSHAFInet6:
		return readIPv6WireFrame(r, frameBuf)
	default:
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "af"))
	}
}

func readIPv4WireFrame(r io.Reader, frameBuf []byte) ([]byte, error) {
	pktBuf := frameBuf[MinWirePayloadBytes:]
	if err := readBodyStrict(r, pktBuf[:ipv4MinHeaderBytes]); err != nil {
		return nil, err
	}
	if pktBuf[0]>>4 != 4 {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "ipv4_header"))
	}
	ihl := int(pktBuf[0] & 0x0f)
	totalLen := int(binary.BigEndian.Uint16(pktBuf[2:4]))
	if ihl < 5 || totalLen < ihl*4 {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "ipv4_header"))
	}
	frameLen := MinWirePayloadBytes + totalLen
	if frameLen > MaxWirePayloadBytes {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "tun_frame"),
			domi18n.Int("size", frameLen),
			domi18n.Int("limit", MaxWirePayloadBytes))
	}
	if totalLen > ipv4MinHeaderBytes {
		if err := readBodyStrict(r, pktBuf[ipv4MinHeaderBytes:totalLen]); err != nil {
			return nil, err
		}
	}
	return frameBuf[:frameLen], nil
}

func readIPv6WireFrame(r io.Reader, frameBuf []byte) ([]byte, error) {
	pktBuf := frameBuf[MinWirePayloadBytes:]
	if err := readBodyStrict(r, pktBuf[:ipv6HeaderBytes]); err != nil {
		return nil, err
	}
	if pktBuf[0]>>4 != 6 {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "ipv6_header"))
	}
	payloadLen := int(binary.BigEndian.Uint16(pktBuf[4:6]))
	if payloadLen == 0 {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "ipv6_jumbogram"))
	}
	totalLen := ipv6HeaderBytes + payloadLen
	frameLen := MinWirePayloadBytes + totalLen
	if frameLen > MaxWirePayloadBytes {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "tun_frame"),
			domi18n.Int("size", frameLen),
			domi18n.Int("limit", MaxWirePayloadBytes))
	}
	if err := readBodyStrict(r, pktBuf[ipv6HeaderBytes:totalLen]); err != nil {
		return nil, err
	}
	return frameBuf[:frameLen], nil
}

func readBodyStrict(r io.Reader, dst []byte) error {
	if _, err := io.ReadFull(r, dst); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// 绝不包装 io.EOF，防止上层将帧内截断误判为正常对端关闭。
			return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "truncated"))
		}
		return err
	}
	return nil
}

// WriteFull 优先在单次 Write 中写全整个切片；仅当底层流返回非零短写且无错时继续补写剩余字节，
// 遇 0 字节或越界短写则立即 fail-closed 返回 io.ErrShortWrite。
func WriteFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
