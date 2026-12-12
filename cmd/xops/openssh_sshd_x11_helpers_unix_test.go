//go:build unix && e2e

package main_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
)

const (
	x11E2EAuthProtoMIT    = "MIT-MAGIC-COOKIE-1"
	x11E2ETCPBasePort     = 6000
	x11E2EMinDisplayNum   = 10
	x11E2EMaxDisplayNum   = 199
	x11E2EPreferredOffset = 50
)

type mockX11ConnRecord struct {
	ByteOrder   byte
	Major       uint16
	Minor       uint16
	AuthName    string
	AuthDataHex string
	Authed      bool
}

type mockX11Server struct {
	displayNum     uint32
	expectedCookie []byte
	ln             net.Listener
	nursery        *conc.Nursery
	mu             sync.Mutex
	records        []mockX11ConnRecord
}

func startMockX11Server(t *testing.T, expectedCookie []byte) *mockX11Server {
	t.Helper()
	if len(expectedCookie) != 16 {
		t.Fatalf("mockX11Server expectedCookie 必须为 16 字节，实际=%d", len(expectedCookie))
	}
	ln, dispNum := listenFreeX11LoopbackDisplay(t)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery(mockX11): %v", err)
	}
	srv := &mockX11Server{
		displayNum:     dispNum,
		expectedCookie: bytes.Clone(expectedCookie),
		ln:             ln,
		nursery:        n,
	}
	if err := n.Go(func(context.Context) error {
		srv.acceptLoop()
		return nil
	}); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("启动 Mock X11 Server acceptLoop 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = n.Close()
	})
	return srv
}

func listenFreeX11LoopbackDisplay(t *testing.T) (net.Listener, uint32) {
	t.Helper()
	const span = x11E2EMaxDisplayNum - x11E2EMinDisplayNum + 1
	var randByte [1]byte
	_, _ = rand.Read(randByte[:])
	startOffset := x11E2EPreferredOffset + int(randByte[0])%(span-x11E2EPreferredOffset)
	var lc net.ListenConfig
	for i := range span {
		dispNum := uint32(x11E2EMinDisplayNum + (startOffset+i)%span)
		addr := fmt.Sprintf("127.0.0.1:%d", x11E2ETCPBasePort+dispNum)
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if err == nil {
			return ln, dispNum
		}
	}
	t.Fatalf("无法在 127.0.0.1:%d-%d 绑定空闲 Mock X11 监听端口",
		x11E2ETCPBasePort+x11E2EMinDisplayNum, x11E2ETCPBasePort+x11E2EMaxDisplayNum)
	return nil, 0
}

func (s *mockX11Server) Display() string {
	return fmt.Sprintf("127.0.0.1:%d.0", s.displayNum)
}

func (s *mockX11Server) DisplayNum() uint32 {
	return s.displayNum
}

func (s *mockX11Server) ExpectedCookieHex() string {
	return hex.EncodeToString(s.expectedCookie)
}

func (s *mockX11Server) Records() []mockX11ConnRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]mockX11ConnRecord, len(s.records))
	copy(out, s.records)
	return out
}

func (s *mockX11Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		_ = s.nursery.Go(func(context.Context) error {
			s.serveConn(c)
			return nil
		})
	}
}

func (s *mockX11Server) serveConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	rec, bo, err := readMockX11SetupPacket(c)
	if err != nil {
		return
	}
	rec.Authed = rec.AuthName == x11E2EAuthProtoMIT && rec.AuthDataHex == s.ExpectedCookieHex()
	s.mu.Lock()
	s.records = append(s.records, rec)
	s.mu.Unlock()

	if !rec.Authed {
		_, _ = c.Write(encodeMockX11Failed(bo, rec.Major, rec.Minor, "mock X11 rejected unexpected cookie"))
		return
	}
	if _, err := c.Write(encodeMockX11Success(bo, rec.Major, rec.Minor)); err != nil {
		return
	}
	_, _ = io.Copy(c, c)
}

func readMockX11SetupPacket(r io.Reader) (mockX11ConnRecord, binary.ByteOrder, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return mockX11ConnRecord{}, nil, err
	}
	var bo binary.ByteOrder
	switch hdr[0] {
	case 'B':
		bo = binary.BigEndian
	case 'l':
		bo = binary.LittleEndian
	default:
		return mockX11ConnRecord{}, nil, fmt.Errorf("invalid X11 byte order: 0x%02x", hdr[0])
	}
	major := bo.Uint16(hdr[2:4])
	minor := bo.Uint16(hdr[4:6])
	nameLen := int(bo.Uint16(hdr[6:8]))
	dataLen := int(bo.Uint16(hdr[8:10]))
	if nameLen > 256 || dataLen > 4096 {
		return mockX11ConnRecord{}, nil, fmt.Errorf("X11 auth lengths out of bounds: name=%d data=%d", nameLen, dataLen)
	}
	authName, err := readPaddedX11Field(r, nameLen)
	if err != nil {
		return mockX11ConnRecord{}, nil, err
	}
	authData, err := readPaddedX11Field(r, dataLen)
	if err != nil {
		return mockX11ConnRecord{}, nil, err
	}
	return mockX11ConnRecord{
		ByteOrder:   hdr[0],
		Major:       major,
		Minor:       minor,
		AuthName:    string(authName),
		AuthDataHex: hex.EncodeToString(authData),
	}, bo, nil
}

func readPaddedX11Field(r io.Reader, n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n+mockX11Pad4(n))
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func mockX11Pad4(n int) int {
	return (4 - (n % 4)) % 4
}

func encodeMockX11Success(bo binary.ByteOrder, major, minor uint16) []byte {
	var pkt [8]byte
	pkt[0] = 1
	bo.PutUint16(pkt[2:4], major)
	bo.PutUint16(pkt[4:6], minor)
	bo.PutUint16(pkt[6:8], 0)
	return pkt[:]
}

func encodeMockX11Failed(bo binary.ByteOrder, major, minor uint16, reason string) []byte {
	pad := mockX11Pad4(len(reason))
	pkt := make([]byte, 8+len(reason)+pad)
	pkt[0] = 0
	pkt[1] = byte(len(reason))
	bo.PutUint16(pkt[2:4], major)
	bo.PutUint16(pkt[4:6], minor)
	bo.PutUint16(pkt[6:8], uint16((len(reason)+pad)/4))
	copy(pkt[8:], reason)
	return pkt
}

func buildXAuthorityRecordBytes(displayNum uint32, cookie []byte) []byte {
	var buf bytes.Buffer
	appendU16 := func(v uint16) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], v)
		buf.Write(b[:])
	}
	appendField := func(raw []byte) {
		appendU16(uint16(len(raw)))
		buf.Write(raw)
	}
	appendU16(0) // FamilyInternet
	appendField([]byte{127, 0, 0, 1})
	appendField([]byte(strconv.FormatUint(uint64(displayNum), 10)))
	appendField([]byte(x11E2EAuthProtoMIT))
	appendField(cookie)
	return buf.Bytes()
}

func writeMockXAuthorityFile(t *testing.T, dir, name string, displayNum uint32, cookie []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buildXAuthorityRecordBytes(displayNum, cookie), 0o600); err != nil {
		t.Fatalf("写入隔离 XAUTHORITY %s 失败: %v", p, err)
	}
	return p
}

func writeMockUntrustedXAuthScript(
	t *testing.T,
	python3Bin, dir, name, argvLogPath string,
	displayNum uint32,
	untrustedCookie []byte,
) string {
	t.Helper()
	recordHex := hex.EncodeToString(buildXAuthorityRecordBytes(displayNum, untrustedCookie))
	pyPath := filepath.Join(dir, name+".py")
	pyBody := fmt.Sprintf(`import json, sys

argv = sys.argv[1:]
with open(%q, "a", encoding="utf-8") as logf:
    logf.write(json.dumps(argv) + "\n")

tmp_file = None
for idx, arg in enumerate(argv):
    if arg == "-f" and idx + 1 < len(argv):
        tmp_file = argv[idx + 1]
        break

if not tmp_file:
    sys.stderr.write("mock xauth: missing -f <file>\n")
    sys.exit(2)

raw = bytes.fromhex(%q)
with open(tmp_file, "wb") as outf:
    outf.write(raw)

for suffix in ("-c", "-l", "-n"):
    with open(tmp_file + suffix, "wb") as sidecar:
        sidecar.write(b"lock")
`, argvLogPath, recordHex)
	if err := os.WriteFile(pyPath, []byte(pyBody), 0o600); err != nil {
		t.Fatalf("写入 mock xauth python 脚本失败: %v", err)
	}
	return writeExecutableShellWrapper(t, dir, name, python3Bin, pyPath)
}

func writeFailingMockXAuthScript(t *testing.T, python3Bin, dir, name, argvLogPath string) string {
	t.Helper()
	pyPath := filepath.Join(dir, name+".py")
	pyBody := fmt.Sprintf(`import json, sys

with open(%q, "a", encoding="utf-8") as logf:
    logf.write(json.dumps(sys.argv[1:]) + "\n")
sys.stderr.write("xauth: (argv):1: couldn't query Security extension on display\n")
sys.exit(1)
`, argvLogPath)
	if err := os.WriteFile(pyPath, []byte(pyBody), 0o600); err != nil {
		t.Fatalf("写入 failing mock xauth python 脚本失败: %v", err)
	}
	return writeExecutableShellWrapper(t, dir, name, python3Bin, pyPath)
}

func writeExecutableShellWrapper(t *testing.T, dir, name, python3Bin, pyPath string) string {
	t.Helper()
	shPath := filepath.Join(dir, name)
	body := fmt.Sprintf("#!/bin/sh\nexec %s %s \"$@\"\n", shellSingleQuote(python3Bin), shellSingleQuote(pyPath))
	if err := os.WriteFile(shPath, []byte(body), 0o700); err != nil {
		t.Fatalf("写入可执行脚本 %s 失败: %v", shPath, err)
	}
	return shPath
}

func readRecordedArgvLines(t *testing.T, path string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 mock xauth argv 日志 %s 失败: %v", path, err)
	}
	var out [][]string
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var argv []string
		if err := jsonv2.Unmarshal([]byte(line), &argv); err != nil {
			t.Fatalf("解析 mock xauth argv JSON %q 失败: %v", line, err)
		}
		out = append(out, argv)
	}
	return out
}

func assertX11RunDirEmpty(t *testing.T, iso isolatedTestEnv) {
	t.Helper()
	x11Dir := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "run", "x11")
	entries, err := os.ReadDir(x11Dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", x11Dir, err)
	}
	if len(entries) > 0 {
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			names = append(names, ent.Name())
		}
		t.Fatalf("XOPS_HOME/run/x11 应已彻底清理所有临时文件(<tmp>/-c/-l/-n)，残留=%v", names)
	}
}

func writeRemoteX11ProbeScript(t *testing.T, dir string) string {
	t.Helper()
	probePath := filepath.Join(dir, "remote_x11_probe.py")
	const probeBody = `import os, socket, struct, subprocess, sys, time

def pad4(n):
    return (4 - (n % 4)) % 4

def recv_exact(sock, n):
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise EOFError("unexpected EOF")
        chunks.extend(part)
    return bytes(chunks)

def parse_display_port(disp):
    if ":" not in disp:
        raise ValueError(f"invalid DISPLAY: {disp!r}")
    _, rest = disp.rsplit(":", 1)
    disp_part = rest.split(".", 1)[0]
    return 6000 + int(disp_part), disp_part

def read_remote_cookie(xauth_bin, disp, disp_num):
    for cmd in ([xauth_bin, "list", disp], [xauth_bin, "list"]):
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "MIT-MAGIC-COOKIE-1":
                if cmd[-1] == disp or parts[0].endswith(f":{disp_num}") or f":{disp_num}." in parts[0]:
                    return parts[2].lower()
    raise RuntimeError(f"cookie not found via xauth list for DISPLAY={disp!r}")

def build_setup(bo, cookie_bytes):
    proto = b"MIT-MAGIC-COOKIE-1"
    fmt = ">BBHHHHH" if bo == "B" else "<BBHHHHH"
    hdr = struct.pack(fmt, ord(bo), 0, 11, 0, len(proto), len(cookie_bytes), 0)
    return hdr + proto + (b"\x00" * pad4(len(proto))) + cookie_bytes + (b"\x00" * pad4(len(cookie_bytes)))

def open_x11_conn(port, bo, cookie_bytes):
    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    s.settimeout(5.0)
    s.sendall(build_setup(bo, cookie_bytes))
    hdr = recv_exact(s, 8)
    fmt = ">BBHHH" if bo == "B" else "<BBHHH"
    status, _, _, _, add_words = struct.unpack(fmt, hdr)
    extra = recv_exact(s, add_words * 4) if add_words > 0 else b""
    return s, status, extra

def main():
    mode, xauth_bin, bo, payload = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    disp = os.environ.get("DISPLAY", "")
    if not disp:
        print("NO_DISPLAY")
        sys.exit(2)
    port, disp_num = parse_display_port(disp)
    cookie_hex = read_remote_cookie(xauth_bin, disp, disp_num)
    cookie_bytes = bytes.fromhex(cookie_hex)
    print(f"REMOTE_DISPLAY={disp}")
    print(f"REMOTE_FAKE_COOKIE={cookie_hex}")

    s1, status1, _ = open_x11_conn(port, bo, cookie_bytes)
    try:
        if status1 != 1:
            print(f"CONN1_STATUS={status1}")
            sys.exit(3)
        raw_payload = payload.encode("utf-8")
        s1.sendall(raw_payload)
        echoed = recv_exact(s1, len(raw_payload))
        if echoed != raw_payload:
            raise RuntimeError(f"echo mismatch: got={echoed!r} want={raw_payload!r}")
        if mode == "echo":
            print(f"X11_ECHO_OK={echoed.decode('utf-8')}")
            return
        if mode != "timeout":
            raise ValueError(f"unknown mode: {mode}")
        print(f"CONN1_OK={echoed.decode('utf-8')}")
        time.sleep(1.3)
        rejected_reason = ""
        try:
            s2, status2, _ = open_x11_conn(port, bo, cookie_bytes)
            s2.close()
            if status2 == 1:
                print("CONN2_UNEXPECTED_SUCCESS=1")
                sys.exit(4)
            rejected_reason = f"status_{status2}"
        except (EOFError, OSError) as exc:
            rejected_reason = type(exc).__name__
        print(f"CONN2_REJECTED={rejected_reason}")
        post = b"still-alive-after-timeout"
        s1.sendall(post)
        post_echo = recv_exact(s1, len(post))
        if post_echo != post:
            raise RuntimeError(f"post-timeout echo mismatch: got={post_echo!r}")
        print(f"CONN1_POST_EXPIRY_OK={post_echo.decode('utf-8')}")
    finally:
        s1.close()

if __name__ == "__main__":
    main()
`
	if err := os.WriteFile(probePath, []byte(probeBody), 0o600); err != nil {
		t.Fatalf("写入远端 X11 探针脚本失败: %v", err)
	}
	return probePath
}

func parseKeyValueLines(stdout string) map[string]string {
	out := make(map[string]string)
	for line := range strings.SplitSeq(stdout, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

func buildRemoteX11ProbeCmd(python3Bin, probePath, mode, xauthBin, byteOrder, payload string) string {
	return fmt.Sprintf("%s %s %s %s %s %s",
		shellSingleQuote(python3Bin),
		shellSingleQuote(probePath),
		shellSingleQuote(mode),
		shellSingleQuote(xauthBin),
		shellSingleQuote(byteOrder),
		shellSingleQuote(payload),
	)
}
