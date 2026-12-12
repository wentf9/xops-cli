package chanconn

import (
	"encoding/binary"
	"io"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	X11ChannelType  = "x11"
	X11AuthProtoMIT = "MIT-MAGIC-COOKIE-1"
	X11CookieBytes  = 16

	x11ByteOrderMSB       byte = 'B'
	x11ByteOrderLSB       byte = 'l'
	x11SetupHeaderBytes        = 12
	maxX11AuthNameLen          = 256
	maxX11AuthDataLen          = 4096
	maxX11FailedReasonLen      = 255
	maxX11OriginatorBytes      = 128
)

type X11SetupPacket struct {
	ByteOrder byte
	Major     uint16
	Minor     uint16
	AuthName  string
	AuthData  []byte
}

func ReadX11ConnectionSetup(r io.Reader) (X11SetupPacket, error) {
	if r == nil {
		return X11SetupPacket{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "reader"))
	}
	var hdr [x11SetupHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return X11SetupPacket{}, err
	}
	bo, ok := x11ByteOrder(hdr[0])
	if !ok {
		return X11SetupPacket{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "x11_byte_order"))
	}
	major := bo.Uint16(hdr[2:4])
	minor := bo.Uint16(hdr[4:6])
	nameLen := int(bo.Uint16(hdr[6:8]))
	dataLen := int(bo.Uint16(hdr[8:10]))
	if nameLen > maxX11AuthNameLen {
		return X11SetupPacket{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit)
	}
	if dataLen > maxX11AuthDataLen {
		return X11SetupPacket{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit)
	}

	var authName string
	if nameLen > 0 {
		nameBuf := make([]byte, nameLen+x11Pad4(nameLen))
		if _, err := io.ReadFull(r, nameBuf); err != nil {
			return X11SetupPacket{}, err
		}
		authName = string(nameBuf[:nameLen])
	}

	var authData []byte
	if dataLen > 0 {
		dataBuf := make([]byte, dataLen+x11Pad4(dataLen))
		if _, err := io.ReadFull(r, dataBuf); err != nil {
			clear(dataBuf)
			return X11SetupPacket{}, err
		}
		authData = dataBuf[:dataLen]
	}

	return X11SetupPacket{
		ByteOrder: hdr[0],
		Major:     major,
		Minor:     minor,
		AuthName:  authName,
		AuthData:  authData,
	}, nil
}

// BuildX11ConnectionSetupPrefix builds the untainted X11 setup header + padded auth protocol name
// and returns the total wire length (including auth data and its 4-byte padding) so callers can
// assemble and wipe the full setup packet locally inside SecretBox.Use without escaping plaintext.
func BuildX11ConnectionSetupPrefix(orig X11SetupPacket, realProto string, authDataLen int) ([]byte, int) {
	bo, ok := x11ByteOrder(orig.ByteOrder)
	if !ok || len(realProto) > maxX11AuthNameLen || authDataLen < 0 || authDataLen > maxX11AuthDataLen {
		return nil, 0
	}
	nameLen := len(realProto)
	namePad := x11Pad4(nameLen)
	dataPad := x11Pad4(authDataLen)
	prefixLen := x11SetupHeaderBytes + nameLen + namePad
	totalLen := prefixLen + authDataLen + dataPad

	prefix := make([]byte, prefixLen)
	prefix[0] = orig.ByteOrder
	bo.PutUint16(prefix[2:4], orig.Major)
	bo.PutUint16(prefix[4:6], orig.Minor)
	bo.PutUint16(prefix[6:8], uint16(nameLen))
	bo.PutUint16(prefix[8:10], uint16(authDataLen))
	copy(prefix[x11SetupHeaderBytes:], realProto)
	return prefix, totalLen
}

// BuildX11SetupFailedReply encodes an X11 §8 Connection Setup Failed reply using the client's byte order.
func BuildX11SetupFailedReply(byteOrder byte, major, minor uint16, reason string) []byte {
	bo, ok := x11ByteOrder(byteOrder)
	if !ok {
		bo = binary.BigEndian
	}
	cleanReason := security.TruncateUTF8Bytes(reason, maxX11FailedReasonLen)
	reasonLen := len(cleanReason)
	reasonPad := x11Pad4(reasonLen)
	additionalWords := (reasonLen + reasonPad) / 4

	pkt := make([]byte, 8+reasonLen+reasonPad)
	pkt[0] = 0 // Failed
	pkt[1] = byte(reasonLen)
	bo.PutUint16(pkt[2:4], major)
	bo.PutUint16(pkt[4:6], minor)
	bo.PutUint16(pkt[6:8], uint16(additionalWords))
	copy(pkt[8:], cleanReason)
	return pkt
}

type x11ChannelExtraWire struct {
	OriginatorAddr string
	OriginatorPort uint32
}

// ParseX11ChannelExtraData parses RFC 4254 §6.3.2 x11 channel open extra data and sanitizes the address.
func ParseX11ChannelExtraData(extra []byte) (originatorAddr string, originatorPort uint32, err error) {
	if len(extra) == 0 {
		return "", 0, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "x11_extra_data"))
	}
	var wire x11ChannelExtraWire
	if err := ssh.Unmarshal(extra, &wire); err != nil {
		return "", 0, domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	cleanAddr := security.TruncateUTF8Bytes(security.SanitizePromptText(wire.OriginatorAddr), maxX11OriginatorBytes)
	return cleanAddr, wire.OriginatorPort, nil
}

func x11ByteOrder(b byte) (binary.ByteOrder, bool) {
	switch b {
	case x11ByteOrderMSB:
		return binary.BigEndian, true
	case x11ByteOrderLSB:
		return binary.LittleEndian, true
	default:
		return nil, false
	}
}

func x11Pad4(n int) int {
	return (4 - (n % 4)) % 4
}
