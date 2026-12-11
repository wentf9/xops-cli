package tunframe

import (
	"encoding/binary"
	"errors"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenSSH tun@openssh.com L3 线缆常量：全平台固定用 OpenBSD 大端地址族（AF_INET=2, AF_INET6=24）与 32768B 帧上限。
const (
	OpenSSHAFInet       uint32 = 2
	OpenSSHAFInet6      uint32 = 24
	MinWirePayloadBytes        = 4
	MaxWirePayloadBytes        = 32768
	MaxIPPacketBytes           = MaxWirePayloadBytes - MinWirePayloadBytes

	ipv4MinHeaderBytes = 20
	ipv6HeaderBytes    = 40
)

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
			return domi18n.EF(ports.ErrCorruptData, domi18n.KeyForwardTUNFrameInvalid, domi18n.Str("kind", "truncated"))
		}
		return err
	}
	return nil
}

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
