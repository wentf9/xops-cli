package agent

import (
	"encoding/binary"
	"io"
	"math"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	frameMagicBytes      = 8
	frameVersionBytes    = 2
	frameCodeBytes       = 1
	framePayloadLenBytes = 4
	frameHeaderBytes     = frameMagicBytes + frameVersionBytes + frameCodeBytes + framePayloadLenBytes
	maxPayloadBytes      = MaxFrameBytes - frameHeaderBytes

	frameOffMagic      = 0
	frameOffVersion    = frameOffMagic + frameMagicBytes
	frameOffCode       = frameOffVersion + frameVersionBytes
	frameOffPayloadLen = frameOffCode + frameCodeBytes

	vaultIDBytes      = 32
	dekBytes          = 32
	maxDEKKeyIDBytes  = 128
	maxStoreCount     = 64
	maxStoreNameBytes = 128

	opInvalid  byte = 0
	opStore    byte = 1
	opFetch    byte = 2
	opStatus   byte = 3
	opEvict    byte = 4
	opEvictAll byte = 5
	opPing     byte = 6

	statusInvalid byte = 0
	statusOK      byte = 1
	statusMiss    byte = 2
	statusError   byte = 3
	statusStale   byte = 4
)

type storeRequest struct {
	key     offline.SessionKey
	dek     [dekBytes]byte
	stores  []string
	idleTTL time.Duration
}

func (r *storeRequest) wipe() {
	clear(r.dek[:])
	clear(r.stores)
	r.stores = nil
}

func writeFrame(w io.Writer, code byte, payload []byte) error {
	if len(payload) > maxPayloadBytes {
		return ErrProtocol
	}
	frame := make([]byte, frameHeaderBytes+len(payload))
	defer clear(frame)
	copy(frame[frameOffMagic:frameOffVersion], ProtocolMagic)
	binary.BigEndian.PutUint16(frame[frameOffVersion:frameOffCode], ProtocolVersion)
	frame[frameOffCode] = code
	binary.BigEndian.PutUint32(frame[frameOffPayloadLen:frameHeaderBytes], uint32(len(payload)))
	copy(frame[frameHeaderBytes:], payload)
	return writeAll(w, frame)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [frameHeaderBytes]byte
	defer clear(hdr[:])
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if string(hdr[frameOffMagic:frameOffVersion]) != ProtocolMagic {
		return 0, nil, ErrProtocol
	}
	if binary.BigEndian.Uint16(hdr[frameOffVersion:frameOffCode]) != ProtocolVersion {
		return 0, nil, ErrProtocol
	}
	code := hdr[frameOffCode]
	payloadLen := binary.BigEndian.Uint32(hdr[frameOffPayloadLen:frameHeaderBytes])
	if payloadLen > maxPayloadBytes {
		return 0, nil, ErrProtocol
	}
	if payloadLen == 0 {
		return code, nil, nil
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		clear(payload)
		return 0, nil, err
	}
	return code, payload, nil
}

func encodeStoreReq(key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) ([]byte, error) {
	if len(dek) != dekBytes {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "dek"))
	}
	if err := validateDEKKeyID(key.DEKKeyID); err != nil {
		return nil, err
	}
	if err := validateStores(stores); err != nil {
		return nil, err
	}
	ttlMS, err := durationToMillis(idleTTL)
	if err != nil {
		return nil, err
	}
	size := vaultIDBytes + 8 + 8 + 2 + len(key.DEKKeyID) + dekBytes + 8 + storesEncodedSize(stores)
	if size > maxPayloadBytes {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSizeExceedsLimit, i18n.Str("field", "store_request"), i18n.Int("max", maxPayloadBytes))
	}
	buf := make([]byte, size)
	pos := 0
	pos += copy(buf[pos:], key.VaultID[:])
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Generation)
	pos += 8
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Epoch)
	pos += 8
	pos = putString(buf, pos, key.DEKKeyID)
	pos += copy(buf[pos:], dek)
	binary.BigEndian.PutUint64(buf[pos:pos+8], ttlMS)
	pos += 8
	putStores(buf, pos, stores)
	return buf, nil
}

func decodeStoreReq(payload []byte) (storeRequest, error) {
	var req storeRequest
	pos := 0
	if len(payload) < vaultIDBytes+8+8+2 {
		return req, ErrProtocol
	}
	copy(req.key.VaultID[:], payload[pos:pos+vaultIDBytes])
	pos += vaultIDBytes
	req.key.Generation = binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	req.key.Epoch = binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	dekKeyID, nextPos, err := readString(payload, pos, maxDEKKeyIDBytes, true)
	if err != nil {
		return req, ErrProtocol
	}
	req.key.DEKKeyID = dekKeyID
	pos = nextPos
	if len(payload)-pos < dekBytes+8+2 {
		return req, ErrProtocol
	}
	copy(req.dek[:], payload[pos:pos+dekBytes])
	pos += dekBytes
	ttlMS := binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	ttl, err := millisToDuration(ttlMS)
	if err != nil {
		req.wipe()
		return storeRequest{}, ErrProtocol
	}
	req.idleTTL = ttl
	stores, endPos, err := readStores(payload, pos)
	if err != nil || endPos != len(payload) {
		req.wipe()
		return storeRequest{}, ErrProtocol
	}
	req.stores = stores
	return req, nil
}

func encodeKeyReq(key offline.SessionKey) ([]byte, error) {
	if err := validateDEKKeyID(key.DEKKeyID); err != nil {
		return nil, err
	}
	size := vaultIDBytes + 8 + 8 + 2 + len(key.DEKKeyID)
	if size > maxPayloadBytes {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSizeExceedsLimit, i18n.Str("field", "key_request"), i18n.Int("max", maxPayloadBytes))
	}
	buf := make([]byte, size)
	pos := 0
	pos += copy(buf[pos:], key.VaultID[:])
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Generation)
	pos += 8
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Epoch)
	pos += 8
	putString(buf, pos, key.DEKKeyID)
	return buf, nil
}

func decodeKeyReq(payload []byte) (offline.SessionKey, error) {
	var key offline.SessionKey
	if len(payload) < vaultIDBytes+8+8+2 {
		return key, ErrProtocol
	}
	pos := 0
	copy(key.VaultID[:], payload[pos:pos+vaultIDBytes])
	pos += vaultIDBytes
	key.Generation = binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	key.Epoch = binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	dekKeyID, endPos, err := readString(payload, pos, maxDEKKeyIDBytes, true)
	if err != nil || endPos != len(payload) {
		return offline.SessionKey{}, ErrProtocol
	}
	key.DEKKeyID = dekKeyID
	return key, nil
}

func encodeFetchResp(dek []byte, stores []string) ([]byte, error) {
	if len(dek) != dekBytes {
		return nil, ErrProtocol
	}
	if err := validateStores(stores); err != nil {
		return nil, ErrProtocol
	}
	size := dekBytes + storesEncodedSize(stores)
	if size > maxPayloadBytes {
		return nil, ErrProtocol
	}
	buf := make([]byte, size)
	pos := copy(buf, dek)
	putStores(buf, pos, stores)
	return buf, nil
}

func decodeFetchResp(payload []byte) ([]byte, []string, error) {
	if len(payload) < dekBytes+2 {
		return nil, nil, ErrProtocol
	}
	dek := make([]byte, dekBytes)
	copy(dek, payload[:dekBytes])
	stores, endPos, err := readStores(payload, dekBytes)
	if err != nil || endPos != len(payload) {
		clear(dek)
		return nil, nil, ErrProtocol
	}
	return dek, stores, nil
}

func encodeEvictReq(vaultID [vaultIDBytes]byte, minEpoch uint64) []byte {
	if minEpoch == 0 {
		buf := make([]byte, vaultIDBytes)
		copy(buf, vaultID[:])
		return buf
	}
	buf := make([]byte, vaultIDBytes+8)
	copy(buf[:vaultIDBytes], vaultID[:])
	binary.BigEndian.PutUint64(buf[vaultIDBytes:], minEpoch)
	return buf
}

func decodeEvictReq(payload []byte) ([vaultIDBytes]byte, uint64, error) {
	var id [vaultIDBytes]byte
	if len(payload) == vaultIDBytes {
		copy(id[:], payload)
		return id, 0, nil
	}
	if len(payload) == vaultIDBytes+8 {
		copy(id[:], payload[:vaultIDBytes])
		return id, binary.BigEndian.Uint64(payload[vaultIDBytes:]), nil
	}
	return id, 0, ErrProtocol
}

func validateDEKKeyID(id string) error {
	if len(id) > maxDEKKeyIDBytes || !utf8.ValidString(id) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "DEKKeyID"))
	}
	return nil
}

func validateStores(stores []string) error {
	if len(stores) > maxStoreCount {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSizeExceedsLimit, i18n.Str("field", "stores"), i18n.Int("max", maxStoreCount))
	}
	for _, s := range stores {
		if len(s) == 0 || len(s) > maxStoreNameBytes || !utf8.ValidString(s) {
			return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "stores"))
		}
	}
	return nil
}

func durationToMillis(d time.Duration) (uint64, error) {
	if d < 0 {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "idleTTL"))
	}
	if d == 0 {
		return 0, nil
	}
	ms := uint64(d / time.Millisecond)
	if ms == 0 {
		return 1, nil
	}
	return ms, nil
}

func millisToDuration(ms uint64) (time.Duration, error) {
	if ms > uint64(math.MaxInt64/int64(time.Millisecond)) {
		return 0, ErrProtocol
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func storesEncodedSize(stores []string) int {
	total := 2
	for _, s := range stores {
		total += 2 + len(s)
	}
	return total
}

func putString(dst []byte, pos int, s string) int {
	binary.BigEndian.PutUint16(dst[pos:pos+2], uint16(len(s)))
	pos += 2
	pos += copy(dst[pos:], s)
	return pos
}

func putStores(dst []byte, pos int, stores []string) int {
	binary.BigEndian.PutUint16(dst[pos:pos+2], uint16(len(stores)))
	pos += 2
	for _, s := range stores {
		pos = putString(dst, pos, s)
	}
	return pos
}

func readString(src []byte, pos, maxLen int, allowEmpty bool) (string, int, error) {
	if len(src)-pos < 2 {
		return "", 0, ErrProtocol
	}
	n := int(binary.BigEndian.Uint16(src[pos : pos+2]))
	pos += 2
	if (!allowEmpty && n == 0) || n > maxLen || len(src)-pos < n {
		return "", 0, ErrProtocol
	}
	raw := src[pos : pos+n]
	if !utf8.Valid(raw) {
		return "", 0, ErrProtocol
	}
	return string(raw), pos + n, nil
}

func readStores(src []byte, pos int) ([]string, int, error) {
	if len(src)-pos < 2 {
		return nil, 0, ErrProtocol
	}
	count := int(binary.BigEndian.Uint16(src[pos : pos+2]))
	pos += 2
	if count > maxStoreCount {
		return nil, 0, ErrProtocol
	}
	if count == 0 {
		return nil, pos, nil
	}
	stores := make([]string, 0, count)
	for range count {
		s, nextPos, err := readString(src, pos, maxStoreNameBytes, false)
		if err != nil {
			return nil, 0, ErrProtocol
		}
		stores = append(stores, s)
		pos = nextPos
	}
	return stores, pos, nil
}
