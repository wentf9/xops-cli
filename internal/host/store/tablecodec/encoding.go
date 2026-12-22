package tablecodec

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/text/encoding/simplifiedchinese"
)

type DecodeResult struct {
	Data       []byte
	Encoding   string
	Transcoded bool
}

// DecodeBytes deterministically decodes UTF-8, UTF-8-BOM, UTF-16LE/BE-BOM, or strict GB18030/GBK bytes into UTF-8.
func DecodeBytes(raw []byte) (DecodeResult, error) {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		rest := raw[3:]
		if !isStrictUTF8Text(rest) {
			return DecodeResult{}, invalidEncodingErr()
		}
		return DecodeResult{Data: rest, Encoding: EncodingUTF8BOM}, nil
	}
	if bytes.HasPrefix(raw, []byte{0xFF, 0xFE}) {
		out, err := decodeStrictUTF16(raw[2:], binary.LittleEndian)
		if err != nil {
			return DecodeResult{}, err
		}
		return DecodeResult{Data: out, Encoding: EncodingUTF16LE, Transcoded: true}, nil
	}
	if bytes.HasPrefix(raw, []byte{0xFE, 0xFF}) {
		out, err := decodeStrictUTF16(raw[2:], binary.BigEndian)
		if err != nil {
			return DecodeResult{}, err
		}
		return DecodeResult{Data: out, Encoding: EncodingUTF16BE, Transcoded: true}, nil
	}
	if isStrictUTF8Text(raw) {
		return DecodeResult{Data: raw, Encoding: EncodingUTF8}, nil
	}
	out, err := decodeStrictGB18030(raw)
	if err != nil {
		return DecodeResult{}, err
	}
	return DecodeResult{Data: out, Encoding: EncodingGB18030, Transcoded: true}, nil
}

func isStrictUTF8Text(raw []byte) bool {
	return bytes.IndexByte(raw, 0) < 0 && utf8.Valid(raw)
}

func decodeStrictUTF16(payload []byte, bo binary.ByteOrder) ([]byte, error) {
	if len(payload)%2 != 0 {
		return nil, invalidEncodingErr()
	}
	units := make([]uint16, len(payload)/2)
	for i := range units {
		units[i] = bo.Uint16(payload[i*2:])
	}
	out := make([]byte, 0, len(payload))
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u == 0 {
			return nil, invalidEncodingErr()
		}
		r := rune(u)
		if utf16.IsSurrogate(r) {
			if i+1 >= len(units) {
				return nil, invalidEncodingErr()
			}
			dec := utf16.DecodeRune(r, rune(units[i+1]))
			if dec == utf8.RuneError {
				return nil, invalidEncodingErr()
			}
			r = dec
			i++
		}
		out = utf8.AppendRune(out, r)
	}
	if !isStrictUTF8Text(out) {
		return nil, invalidEncodingErr()
	}
	return out, nil
}

func decodeStrictGB18030(raw []byte) ([]byte, error) {
	if len(raw) == 0 || bytes.IndexByte(raw, 0) >= 0 {
		return nil, invalidEncodingErr()
	}
	decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw)
	if err != nil || !isStrictUTF8Text(decoded) || bytes.ContainsRune(decoded, utf8.RuneError) {
		return nil, invalidEncodingErr()
	}
	return decoded, nil
}

func invalidEncodingErr() error {
	return domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidEncoding)
}
