//go:build unix

package nativemux

import (
	"cmp"
	"maps"
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxNativeEnvVars = 512

type NewSessionWire struct {
	ReqID      uint32
	WantTTY    bool
	WantX11    bool
	WantAgent  bool
	Subsystem  bool
	EscapeChar uint32
	Term       string
	Cmd        string
	Env        map[string]string
}

type StdioFwdWire struct {
	ReqID uint32
	Host  string
	Port  uint16
}

const muxWireReserved = ""

func boolToU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func EncodeNewSession(w NewSessionWire) []byte {
	body := muxstream.AppendU32(nil, w.ReqID)
	body = muxstream.AppendStr(body, muxWireReserved)
	body = muxstream.AppendU32(body, boolToU32(w.WantTTY))
	body = muxstream.AppendU32(body, boolToU32(w.WantX11))
	body = muxstream.AppendU32(body, boolToU32(w.WantAgent))
	body = muxstream.AppendU32(body, boolToU32(w.Subsystem))
	body = muxstream.AppendU32(body, w.EscapeChar)
	body = muxstream.AppendStr(body, w.Term)
	body = muxstream.AppendStr(body, w.Cmd)
	for _, k := range slices.Sorted(maps.Keys(w.Env)) {
		body = muxstream.AppendStr(body, k+"="+w.Env[k])
	}
	return body
}

func DecodeNewSession(body []byte) (NewSessionWire, error) {
	rd := muxstream.NewReader(body)
	reqID, e0 := rd.ReadUint32()
	reserved, e1 := rd.ReadString()
	_ = reserved
	wTTY, e2 := rd.ReadUint32()
	wX11, e3 := rd.ReadUint32()
	wAgent, e4 := rd.ReadUint32()
	subsys, e5 := rd.ReadUint32()
	esc, e6 := rd.ReadUint32()
	term, e7 := rd.ReadString()
	cmd, e8 := rd.ReadString()
	if err := cmp.Or(e0, e1, e2, e3, e4, e5, e6, e7, e8); err != nil {
		return NewSessionWire{ReqID: reqID}, err
	}
	env, err := decodeEnvList(&rd)
	if err != nil {
		return NewSessionWire{ReqID: reqID}, err
	}
	return NewSessionWire{
		ReqID: reqID, WantTTY: wTTY != 0, WantX11: wX11 != 0, WantAgent: wAgent != 0,
		Subsystem: subsys != 0, EscapeChar: esc, Term: term, Cmd: cmd, Env: env,
	}, nil
}

func decodeEnvList(rd *muxstream.Reader) (map[string]string, error) {
	if rd.Remaining() == 0 {
		return nil, nil
	}
	env := make(map[string]string)
	for rd.Remaining() > 0 {
		if len(env) >= maxNativeEnvVars {
			return nil, ports.ErrLimitExceeded
		}
		kv, err := rd.ReadString()
		if err != nil {
			return nil, err
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "env"))
		}
		env[k] = v
	}
	return env, nil
}

func EncodeStdioFwd(reqID uint32, target netaddr.HostPort) []byte {
	body := muxstream.AppendU32(nil, reqID)
	body = muxstream.AppendStr(body, muxWireReserved)
	body = muxstream.AppendStr(body, target.Host().String())
	return muxstream.AppendU32(body, uint32(target.Port()))
}

func DecodeStdioFwd(body []byte) (StdioFwdWire, error) {
	rd := muxstream.NewReader(body)
	reqID, e0 := rd.ReadUint32()
	reserved, e1 := rd.ReadString()
	_ = reserved
	host, e2 := rd.ReadString()
	port, e3 := rd.ReadUint32()
	if err := cmp.Or(e0, e1, e2, e3); err != nil {
		return StdioFwdWire{ReqID: reqID}, err
	}
	if host == "" || port == 0 || port > math.MaxUint16 {
		return StdioFwdWire{ReqID: reqID}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "stdio_fwd_target"))
	}
	return StdioFwdWire{ReqID: reqID, Host: host, Port: uint16(port)}, nil
}

// SendFDs 逐条发送单枚 FD（OpenSSH 规范要求 1-FD/SCM_RIGHTS 消息，不可合批）。
func SendFDs(conn *net.UnixConn, files ...*os.File) error {
	for _, f := range files {
		if err := osfs.SendUnixFD(conn, f); err != nil {
			return err
		}
	}
	return nil
}

func RecvFDs(conn *net.UnixConn, count int) ([]*os.File, error) {
	files := make([]*os.File, 0, count)
	for range count {
		f, err := osfs.RecvUnixFD(conn)
		if err != nil {
			closeFiles(files...)
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

func closeFiles(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func readSessionOpened(conn *net.UnixConn, wantReqID uint32) (uint32, error) {
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return 0, err
	}
	if respType != SSessionOpened {
		return 0, muxstream.DecodeServerError(respType, respBody)
	}
	rd := muxstream.NewReader(respBody)
	gotID, e1 := rd.ReadUint32()
	sessID, e2 := rd.ReadUint32()
	if err := cmp.Or(e1, e2); err != nil || gotID != wantReqID {
		return 0, ports.ErrCorruptData
	}
	return sessID, nil
}

// SignalMasterWINCH 向原生 Master 发 SIGWINCH 通知终端尺寸变更（协议无 MUX_C_TERM_CHNG）。
func SignalMasterWINCH(pid uint32) error {
	if pid == 0 || pid > math.MaxInt32 {
		return ports.ErrUnsupported
	}
	return syscall.Kill(int(pid), syscall.SIGWINCH)
}
