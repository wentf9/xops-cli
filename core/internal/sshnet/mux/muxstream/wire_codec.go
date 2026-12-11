package muxstream

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	ProtocolVersion uint32 = 4

	MsgHello          uint32 = 0x00000001
	CAliveCheck       uint32 = 0x10000004
	CTerminate        uint32 = 0x10000005
	COpenFwd          uint32 = 0x10000006
	CCloseFwd         uint32 = 0x10000007
	CStopListening    uint32 = 0x10000009
	CProxy            uint32 = 0x1000000f
	SOK               uint32 = 0x80000001
	SPermissionDenied uint32 = 0x80000002
	SFailure          uint32 = 0x80000003
	SAlive            uint32 = 0x80000005
	SRemotePort       uint32 = 0x80000007
	SProxy            uint32 = 0x8000000f

	FwdLocal    uint32 = 1
	FwdRemote   uint32 = 2
	FwdDynamic  uint32 = 3
	FwdPortUnix uint32 = 0xfffffffe // OpenSSH StreamLocal 端口哨兵值 (-2)
)

const (
	ExtXOpsStreamMux = "xops-stream-mux@xops.dev"

	XOpsCOpenSession       uint32 = 0x7f000001
	XOpsCOpenSFTP          uint32 = 0x7f000002
	XOpsCDialTCP           uint32 = 0x7f000003
	XOpsCDialStreamLocal   uint32 = 0x7f000004
	XOpsCOpenTUN           uint32 = 0x7f000005
	XOpsCListenTCP         uint32 = 0x7f000006
	XOpsCListenStreamLocal uint32 = 0x7f000007
	XOpsCOpenTUNFwd        uint32 = 0x7f000008
	XOpsCCloseTUNFwd       uint32 = 0x7f000009
	XOpsSBoundAddr         uint32 = 0x7f800001

	SessMsgStartExec  uint32 = 0x7f100001
	SessMsgStartShell uint32 = 0x7f100002
	SessMsgStdinData  uint32 = 0x7f100003
	SessMsgStdinEOF   uint32 = 0x7f100004
	SessMsgResizePTY  uint32 = 0x7f100005
	SessMsgSignal     uint32 = 0x7f100006
	SessMsgClose      uint32 = 0x7f100007

	SessMsgStarted    uint32 = 0x7f200001
	SessMsgStdoutData uint32 = 0x7f200002
	SessMsgStdoutEOF  uint32 = 0x7f200003
	SessMsgStderrData uint32 = 0x7f200004
	SessMsgStderrEOF  uint32 = 0x7f200005
	SessMsgOutcome    uint32 = 0x7f200006
	SessMsgCtrlReply  uint32 = 0x7f200007

	LstMsgAccept         uint32 = 0x7f300001
	LstMsgData           uint32 = 0x7f300002
	LstMsgCloseWrite     uint32 = 0x7f300003
	LstMsgClose          uint32 = 0x7f300004
	LstMsgListenerClosed uint32 = 0x7f300005
)

type Reader struct {
	buf []byte
}

func NewReader(buf []byte) Reader { return Reader{buf: buf} }

func (r *Reader) Remaining() int { return len(r.buf) }

func (r *Reader) ReadUint32() (uint32, error) {
	if len(r.buf) < 4 {
		return 0, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxFrameTruncated)
	}
	v := binary.BigEndian.Uint32(r.buf[:4])
	r.buf = r.buf[4:]
	return v, nil
}

func (r *Reader) ReadBytes() ([]byte, error) {
	n, err := r.ReadUint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.buf)) {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxFrameTruncated)
	}
	out := r.buf[:n]
	r.buf = r.buf[n:]
	return out, nil
}

func (r *Reader) ReadString() (string, error) {
	b, err := r.ReadBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func AppendU32(dst []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(dst, v) }

func AppendBytes(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func AppendStr(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func WritePacket(w io.Writer, msgType uint32, body []byte) error {
	pktLen := 4 + len(body)
	if pktLen > MaxPacketBytes {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyMuxPacketTooLarge, domi18n.Int("size", pktLen), domi18n.Int("limit", MaxPacketBytes))
	}
	frame := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(frame[0:4], uint32(pktLen))
	binary.BigEndian.PutUint32(frame[4:8], msgType)
	copy(frame[8:], body)
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func ReadPacket(r io.Reader) (uint32, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:])
	if pktLen < 4 || pktLen > MaxPacketBytes {
		return 0, nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "packet_length"), domi18n.Uint64("value", uint64(pktLen)))
	}
	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return binary.BigEndian.Uint32(buf[:4]), buf[4:], nil
}

func WriteHello(w io.Writer, advertiseXOps bool) error {
	return WriteHelloEx(w, advertiseXOps, AllXOpsCaps, nil)
}

func ReadHello(r io.Reader) (map[string]string, error) {
	msgType, body, err := ReadPacket(r)
	if err != nil {
		return nil, err
	}
	if msgType != MsgHello {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxUnexpectedFrame, domi18n.Str("actual", fmt.Sprintf("%#x", msgType)), domi18n.Str("expected", "MUX_MSG_HELLO"))
	}
	rd := NewReader(body)
	ver, err := rd.ReadUint32()
	if err != nil {
		return nil, err
	}
	if ver != ProtocolVersion {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxProtoVersion, domi18n.Uint64("version", uint64(ver)))
	}
	exts := make(map[string]string)
	for rd.Remaining() > 0 {
		k, e1 := rd.ReadString()
		v, e2 := rd.ReadString()
		if err := cmp.Or(e1, e2); err != nil {
			return nil, err
		}
		exts[k] = v
	}
	return exts, nil
}

func ExchangeClientHello(rw io.ReadWriter) (map[string]string, error) {
	if err := WriteHello(rw, true); err != nil {
		return nil, err
	}
	return ReadHello(rw)
}

func SendAliveCheck(rw io.ReadWriter, reqID uint32) (uint32, error) {
	if err := WritePacket(rw, CAliveCheck, AppendU32(nil, reqID)); err != nil {
		return 0, err
	}
	msgType, body, err := ReadPacket(rw)
	if err != nil {
		return 0, err
	}
	if msgType != SAlive {
		return 0, DecodeServerError(msgType, body)
	}
	rd := NewReader(body)
	gotID, e1 := rd.ReadUint32()
	pid, e2 := rd.ReadUint32()
	if err := cmp.Or(e1, e2); err != nil {
		return 0, err
	}
	if gotID != reqID {
		return 0, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch, domi18n.Str("field", "req_id"), domi18n.Uint64("expected", uint64(reqID)), domi18n.Uint64("actual", uint64(gotID)))
	}
	return pid, nil
}

func DecodeServerError(msgType uint32, body []byte) error {
	rd := NewReader(body)
	reqID, _ := rd.ReadUint32()
	_ = reqID
	reason, _ := rd.ReadString()
	switch msgType {
	case SPermissionDenied:
		if reason == "" {
			return ports.ErrPermissionDenied
		}
		return domi18n.WrapSentinel(ports.ErrPermissionDenied, domi18n.E(domi18n.KeyMuxRemoteError, domi18n.BoundStr("detail", reason)))
	case SFailure:
		if reason == "" {
			return ports.ErrInvalidArgument
		}
		sentinel := ports.ErrInvalidArgument
		if isUnsupportedMuxReason(reason) {
			sentinel = ports.ErrUnsupported
		}
		return domi18n.WrapSentinel(sentinel, domi18n.E(domi18n.KeyMuxRemoteError, domi18n.BoundStr("detail", reason)))
	default:
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxUnexpectedFrame, domi18n.Str("actual", fmt.Sprintf("%#x", msgType)), domi18n.Str("expected", "MUX_S_RESPONSE"))
	}
}

func WriteStatusReply(w io.Writer, msgType, reqID uint32, reason string) error {
	body := AppendU32(nil, reqID)
	if msgType == SFailure || msgType == SPermissionDenied {
		body = AppendStr(body, reason)
	}
	return WritePacket(w, msgType, body)
}

func EncodeForwardWire(reqID uint32, spec ports.ForwardSpec) (uint32, []byte, error) {
	if spec.Direction() == ports.ForwardTUN {
		ts, ok := spec.TUN().Get()
		if !ok || !ts.IsValid() {
			return 0, nil, ports.ErrInvalidArgument
		}
		body := AppendU32(nil, reqID)
		body = AppendU32(body, uint32(ts.Mode()))
		body = AppendU32(body, ts.LocalUnit())
		body = AppendU32(body, ts.RemoteUnit())
		return XOpsCOpenTUNFwd, body, nil
	}
	fwdType, err := directionToWireFwdType(spec.Direction())
	if err != nil {
		return 0, nil, err
	}
	lHost, lPort, err := encodeEndpointHostPort(spec.BindKind(), spec.BindAddr())
	if err != nil {
		return 0, nil, err
	}
	var cHost string
	var cPort uint32
	if spec.Direction() != ports.ForwardDynamic && !spec.IsReverseDynamic() {
		cHost, cPort, err = encodeEndpointHostPort(spec.TargetKind(), spec.TargetAddr())
		if err != nil {
			return 0, nil, err
		}
	}
	body := AppendU32(nil, reqID)
	body = AppendU32(body, fwdType)
	body = AppendStr(body, lHost)
	body = AppendU32(body, lPort)
	body = AppendStr(body, cHost)
	body = AppendU32(body, cPort)
	return COpenFwd, body, nil
}

func DecodeForwardWire(body []byte) (uint32, ports.ForwardSpec, error) {
	rd := NewReader(body)
	reqID, e1 := rd.ReadUint32()
	fwdType, e2 := rd.ReadUint32()
	lHost, e3 := rd.ReadString()
	lPort, e4 := rd.ReadUint32()
	cHost, e5 := rd.ReadString()
	cPort, e6 := rd.ReadUint32()
	if err := cmp.Or(e1, e2, e3, e4, e5, e6); err != nil {
		return 0, algebraic.Zero[ports.ForwardSpec](), err
	}
	dir, err := wireFwdTypeToDirection(fwdType)
	if err != nil {
		return reqID, algebraic.Zero[ports.ForwardSpec](), err
	}
	bindKind, bindAddr, err := decodeEndpointHostPort(lHost, lPort)
	if err != nil {
		return reqID, algebraic.Zero[ports.ForwardSpec](), err
	}
	if dir == ports.ForwardDynamic || (dir == ports.ForwardRemote && cHost == "" && cPort == 0) {
		sp, err := ports.NewTypedForwardSpec(dir, bindKind, bindAddr, ports.ForwardEndpointInvalid, "")
		return reqID, sp, err
	}
	targetKind, targetAddr, err := decodeEndpointHostPort(cHost, cPort)
	if err != nil {
		return reqID, algebraic.Zero[ports.ForwardSpec](), err
	}
	sp, err := ports.NewTypedForwardSpec(dir, bindKind, bindAddr, targetKind, targetAddr)
	return reqID, sp, err
}

func DecodeTUNForwardWire(body []byte) (uint32, ports.ForwardSpec, error) {
	rd := NewReader(body)
	reqID, e1 := rd.ReadUint32()
	modeRaw, e2 := rd.ReadUint32()
	lUnit, e3 := rd.ReadUint32()
	rUnit, e4 := rd.ReadUint32()
	if err := cmp.Or(e1, e2, e3, e4); err != nil {
		return 0, algebraic.Zero[ports.ForwardSpec](), err
	}
	mode, err := WireToTUNMode(modeRaw)
	if err != nil {
		return reqID, algebraic.Zero[ports.ForwardSpec](), err
	}
	ts, err := ports.NewTUNSpec(mode, lUnit, rUnit)
	if err != nil {
		return reqID, algebraic.Zero[ports.ForwardSpec](), err
	}
	sp, err := ports.NewForwardTUNSpec(ts)
	return reqID, sp, err
}

func WireToTUNMode(v uint32) (ports.TUNMode, error) {
	switch v {
	case uint32(ports.TUNModePointToPoint):
		return ports.TUNModePointToPoint, nil
	case uint32(ports.TUNModeEthernet):
		return ports.TUNModeEthernet, nil
	default:
		return ports.TUNModeInvalid, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "tun_mode"), domi18n.Uint64("value", uint64(v)))
	}
}

func directionToWireFwdType(dir ports.ForwardDirection) (uint32, error) {
	switch dir {
	case ports.ForwardLocal:
		return FwdLocal, nil
	case ports.ForwardRemote:
		return FwdRemote, nil
	case ports.ForwardDynamic:
		return FwdDynamic, nil
	default:
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyForwardDirUnsupported, domi18n.Str("direction", dir.String()))
	}
}

func wireFwdTypeToDirection(t uint32) (ports.ForwardDirection, error) {
	switch t {
	case FwdLocal:
		return ports.ForwardLocal, nil
	case FwdRemote:
		return ports.ForwardRemote, nil
	case FwdDynamic:
		return ports.ForwardDynamic, nil
	default:
		return ports.ForwardDirectionInvalid, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward_type"), domi18n.Uint64("value", uint64(t)))
	}
}

func encodeEndpointHostPort(kind ports.ForwardEndpointKind, addr string) (string, uint32, error) {
	if kind == ports.ForwardEndpointUnix {
		return addr, FwdPortUnix, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindAddrInvalid, domi18n.BoundStr("addr", addr))
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyForwardBindPortInvalid, domi18n.BoundStr("port", portStr))
	}
	return host, uint32(p), nil
}

func decodeEndpointHostPort(host string, port uint32) (ports.ForwardEndpointKind, string, error) {
	if port == FwdPortUnix {
		return ports.ForwardEndpointUnix, host, nil
	}
	if port > math.MaxUint16 {
		return ports.ForwardEndpointTCP, "", domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "tcp_port"),
			domi18n.Uint64("value", uint64(port)),
			domi18n.Int("min", 0),
			domi18n.Int("max", math.MaxUint16),
		)
	}
	return ports.ForwardEndpointTCP, net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)), nil
}

func EncodeCommandPlan(cmd execution.CommandPlan) ([]byte, error) {
	return jsonv2.Marshal(cmd, jsonv2.Deterministic(true))
}

func DecodeCommandPlan(raw []byte) (execution.CommandPlan, error) {
	var cmd execution.CommandPlan
	if err := jsonv2.Unmarshal(raw, &cmd); err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if !cmd.IsValid() {
		return algebraic.Zero[execution.CommandPlan](), ports.ErrInvalidArgument
	}
	return cmd, nil
}

func EncodeOutcomePayload(outcome execution.ExecutionOutcome, waitErr error) ([]byte, error) {
	var buf bytes.Buffer
	if outcome != nil && outcome.IsValid() {
		enc := jsontext.NewEncoder(&buf)
		if err := execution.MarshalOutcomeTo(enc, outcome); err != nil {
			return nil, err
		}
	}
	errStr := ""
	if waitErr != nil {
		errStr = waitErr.Error()
	}
	return AppendStr(AppendBytes(nil, buf.Bytes()), errStr), nil
}

func DecodeOutcomePayload(body []byte) (execution.ExecutionOutcome, error, error) {
	rd := NewReader(body)
	rawJSON, e1 := rd.ReadBytes()
	errStr, e2 := rd.ReadString()
	if err := cmp.Or(e1, e2); err != nil {
		return nil, nil, err
	}
	var outcome execution.ExecutionOutcome
	if len(rawJSON) > 0 {
		dec := jsontext.NewDecoder(bytes.NewReader(rawJSON))
		var uErr error
		outcome, uErr = execution.UnmarshalOutcomeFrom(dec)
		if uErr != nil {
			return nil, nil, uErr
		}
	}
	var waitErr error
	if errStr != "" {
		waitErr = domi18n.E(domi18n.KeyMuxRemoteError, domi18n.BoundStr("detail", errStr))
	}
	return outcome, waitErr, nil
}

func EncodePTYAndEnv(dst []byte, ptyOpt algebraic.Option[ports.PTYRequest], env map[string]string) []byte {
	if p, ok := ptyOpt.Get(); ok && p.IsValid() {
		dst = AppendU32(dst, 1)
		dst = AppendStr(dst, p.Term())
		dst = AppendU32(dst, uint32(p.Size().Cols()))
		dst = AppendU32(dst, uint32(p.Size().Rows()))
	} else {
		dst = AppendU32(dst, 0)
	}
	dst = AppendU32(dst, uint32(len(env)))
	for k, v := range env {
		dst = AppendStr(AppendStr(dst, k), v)
	}
	return dst
}

func DecodePTYAndEnv(rd *Reader) (algebraic.Option[ports.PTYRequest], map[string]string, error) {
	ptyOpt, err := decodePTYOpt(rd)
	if err != nil {
		return ptyOpt, nil, err
	}
	env, err := decodeEnvMap(rd)
	return ptyOpt, env, err
}

func decodePTYOpt(rd *Reader) (algebraic.Option[ports.PTYRequest], error) {
	hasPTY, err := rd.ReadUint32()
	if err != nil || hasPTY == 0 {
		return algebraic.None[ports.PTYRequest](), err
	}
	term, e1 := rd.ReadString()
	cols, e2 := rd.ReadUint32()
	rows, e3 := rd.ReadUint32()
	if err := cmp.Or(e1, e2, e3); err != nil {
		return algebraic.None[ports.PTYRequest](), err
	}
	if cols == 0 || cols > math.MaxUint16 || rows == 0 || rows > math.MaxUint16 {
		return algebraic.None[ports.PTYRequest](), domi18n.EF(ports.ErrInvalidTTYSize, domi18n.KeyMuxPTYSizeInvalid, domi18n.Uint64("cols", uint64(cols)), domi18n.Uint64("rows", uint64(rows)))
	}
	sz, err := ports.NewTerminalSize(uint16(cols), uint16(rows))
	if err != nil {
		return algebraic.None[ports.PTYRequest](), err
	}
	pr, err := ports.NewPTYRequest(term, sz)
	if err != nil {
		return algebraic.None[ports.PTYRequest](), err
	}
	return algebraic.Some(pr), nil
}

func decodeEnvMap(rd *Reader) (map[string]string, error) {
	envCount, err := rd.ReadUint32()
	if err != nil || envCount == 0 {
		return nil, err
	}
	if envCount > 512 {
		return nil, ports.ErrLimitExceeded
	}
	env := make(map[string]string, envCount)
	for range envCount {
		k, e1 := rd.ReadString()
		v, e2 := rd.ReadString()
		if err := cmp.Or(e1, e2); err != nil {
			return nil, err
		}
		env[k] = v
	}
	return env, nil
}
