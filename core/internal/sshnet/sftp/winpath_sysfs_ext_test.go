package sftp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

type wireReqRecord struct {
	pktType byte
	path1   string
	path2   string
}

type wireStubNode struct {
	isDir        bool
	reportedSize uint64
	data         []byte
}

type wireRecordSFTPServer struct {
	mu          sync.Mutex
	cwd         string
	nodes       map[string]*wireStubNode
	realpathMap map[string]string
	handles     map[string]*wireStubNode
	nextHnd     uint64
	reqs        []wireReqRecord
}

func newWireRecordSFTPServer(cwd string) *wireRecordSFTPServer {
	return &wireRecordSFTPServer{
		cwd:         cwd,
		nodes:       make(map[string]*wireStubNode),
		realpathMap: make(map[string]string),
		handles:     make(map[string]*wireStubNode),
	}
}

func openWireRecordSFTPClient(t *testing.T, srv *wireRecordSFTPServer) *sftp.Client {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	done := make(chan struct{})
	if err := n.Go(func(context.Context) error {
		defer close(done)
		srv.serve(srvConn)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	rw := &syncCloseRWC{ReadWriteCloser: cliConn, done: done, nursery: &concNurseryCloser{closeFn: n.Close}}
	cli, err := sftp.OpenStream(context.Background(), rw, sftp.Config{})
	if err != nil {
		_ = rw.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	return cli
}

func (s *wireRecordSFTPServer) record(pktType byte, p1, p2 string) {
	s.mu.Lock()
	s.reqs = append(s.reqs, wireReqRecord{pktType: pktType, path1: p1, path2: p2})
	s.mu.Unlock()
}

func (s *wireRecordSFTPServer) snapshotReqs() []wireReqRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

func (s *wireRecordSFTPServer) serve(conn io.ReadWriteCloser) {
	defer func() { _ = conn.Close() }()
	pktType, _, err := readTestPkt(conn)
	if err != nil || pktType != fxpInit {
		return
	}
	verBody := binary.BigEndian.AppendUint32(nil, 3)
	verBody = appendTestStr(verBody, "posix-rename@openssh.com")
	verBody = appendTestStr(verBody, "1")
	if err := writeTestPkt(conn, fxpVersion, verBody); err != nil {
		return
	}
	for {
		pt, body, err := readTestPkt(conn)
		if err != nil || len(body) < 4 {
			return
		}
		reqID := binary.BigEndian.Uint32(body[:4])
		rt, rb := s.dispatch(pt, reqID, body[4:])
		if err := writeTestPkt(conn, rt, rb); err != nil {
			return
		}
	}
}

func (s *wireRecordSFTPServer) dispatch(pktType byte, reqID uint32, body []byte) (byte, []byte) {
	switch pktType {
	case fxpRealpath:
		return s.handleRealpath(reqID, body)
	case fxpStat, fxpLstat:
		return s.handleStat(pktType, reqID, body)
	case fxpOpen:
		return s.handleOpen(reqID, body)
	case fxpFstat:
		return s.handleFstat(reqID, body)
	case fxpRead:
		return s.handleRead(reqID, body)
	case fxpWrite, fxpFsetstat, fxpClose:
		return s.handleHandleWriteOrClose(pktType, reqID, body)
	case fxpMkdir:
		return s.handleMkdir(reqID, body)
	case fxpExtended:
		return s.handleExtended(reqID, body)
	default:
		return buildStatusPkt(reqID, fxUnsupported, "unsupported")
	}
}

func (s *wireRecordSFTPServer) handleRealpath(reqID uint32, body []byte) (byte, []byte) {
	p, _, _ := readTestStr(body)
	s.record(fxpRealpath, p, "")
	if p == "." {
		return buildSingleNamePkt(reqID, s.cwd, encodeWireStubAttrs(&wireStubNode{isDir: true}))
	}
	s.mu.Lock()
	mapped, ok := s.realpathMap[p]
	s.mu.Unlock()
	if ok {
		return buildSingleNamePkt(reqID, mapped, encodeWireStubAttrs(&wireStubNode{isDir: true}))
	}
	return buildSingleNamePkt(reqID, p, encodeWireStubAttrs(&wireStubNode{isDir: true}))
}

func (s *wireRecordSFTPServer) handleStat(pktType byte, reqID uint32, body []byte) (byte, []byte) {
	p, _, _ := readTestStr(body)
	s.record(pktType, p, "")
	s.mu.Lock()
	node, ok := s.nodes[p]
	s.mu.Unlock()
	if !ok {
		return buildStatusPkt(reqID, fxNoSuchFile, "not found")
	}
	return fxpAttrs, append(binary.BigEndian.AppendUint32(nil, reqID), encodeWireStubAttrs(node)...)
}

func (s *wireRecordSFTPServer) handleOpen(reqID uint32, body []byte) (byte, []byte) {
	p, rest, _ := readTestStr(body)
	var pflags uint32
	if len(rest) >= 4 {
		pflags = binary.BigEndian.Uint32(rest[:4])
	}
	s.record(fxpOpen, p, "")
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.nodes[p]
	if !ok && pflags&fxfCreat != 0 {
		node = &wireStubNode{}
		s.nodes[p] = node
		ok = true
	}
	if !ok {
		return buildStatusPkt(reqID, fxNoSuchFile, "not found")
	}
	s.nextHnd++
	hid := "h-" + string(rune('a'+s.nextHnd%26))
	s.handles[hid] = node
	return fxpHandle, appendTestBytes(binary.BigEndian.AppendUint32(nil, reqID), []byte(hid))
}

func (s *wireRecordSFTPServer) handleFstat(reqID uint32, body []byte) (byte, []byte) {
	hid, _, _ := readTestBytes(body)
	s.mu.Lock()
	node, ok := s.handles[string(hid)]
	s.mu.Unlock()
	if !ok {
		return buildStatusPkt(reqID, fxFailure, "bad handle")
	}
	return fxpAttrs, append(binary.BigEndian.AppendUint32(nil, reqID), encodeWireStubAttrs(node)...)
}

func (s *wireRecordSFTPServer) handleRead(reqID uint32, body []byte) (byte, []byte) {
	hid, rest, ok := readTestBytes(body)
	if !ok || len(rest) < 12 {
		return buildStatusPkt(reqID, fxFailure, "bad read")
	}
	off := binary.BigEndian.Uint64(rest[:8])
	want := binary.BigEndian.Uint32(rest[8:12])
	s.mu.Lock()
	node, exists := s.handles[string(hid)]
	s.mu.Unlock()
	if !exists {
		return buildStatusPkt(reqID, fxFailure, "bad handle")
	}
	if off >= uint64(len(node.data)) {
		return buildStatusPkt(reqID, fxEOF, "eof")
	}
	end := min(off+uint64(want), uint64(len(node.data)))
	return fxpData, appendTestBytes(binary.BigEndian.AppendUint32(nil, reqID), node.data[off:end])
}

func (s *wireRecordSFTPServer) handleHandleWriteOrClose(pktType byte, reqID uint32, body []byte) (byte, []byte) {
	hid, rest, _ := readTestBytes(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if pktType == fxpClose {
		delete(s.handles, string(hid))
		return buildStatusPkt(reqID, fxOK, "ok")
	}
	if pktType == fxpWrite && len(rest) >= 8 {
		if node, ok := s.handles[string(hid)]; ok {
			data, _, _ := readTestBytes(rest[8:])
			node.data = append(node.data, data...)
			node.reportedSize = uint64(len(node.data))
		}
	}
	return buildStatusPkt(reqID, fxOK, "ok")
}

func (s *wireRecordSFTPServer) handleMkdir(reqID uint32, body []byte) (byte, []byte) {
	p, _, _ := readTestStr(body)
	s.record(fxpMkdir, p, "")
	s.mu.Lock()
	s.nodes[p] = &wireStubNode{isDir: true}
	s.mu.Unlock()
	return buildStatusPkt(reqID, fxOK, "ok")
}

func (s *wireRecordSFTPServer) handleExtended(reqID uint32, body []byte) (byte, []byte) {
	name, rest, _ := readTestStr(body)
	if name != "posix-rename@openssh.com" {
		return buildStatusPkt(reqID, fxUnsupported, "unsupported")
	}
	src, rest2, _ := readTestStr(rest)
	dst, _, _ := readTestStr(rest2)
	s.record(fxpExtended, src, dst)
	s.mu.Lock()
	if node, ok := s.nodes[src]; ok {
		s.nodes[dst] = node
		delete(s.nodes, src)
	}
	s.mu.Unlock()
	return buildStatusPkt(reqID, fxOK, "ok")
}

func encodeWireStubAttrs(n *wireStubNode) []byte {
	mode := uint32(0o100644)
	if n.isDir {
		mode = 0o040755
	}
	size := n.reportedSize
	if size == 0 && len(n.data) > 0 && !n.isDir {
		size = uint64(len(n.data))
	}
	const (
		fxpAttrSize      uint32 = 0x01
		fxpAttrPerm      uint32 = 0x04
		fxpAttrACModTime uint32 = 0x08
	)
	out := binary.BigEndian.AppendUint32(nil, fxpAttrSize|fxpAttrPerm|fxpAttrACModTime)
	out = binary.BigEndian.AppendUint64(out, size)
	out = binary.BigEndian.AppendUint32(out, mode)
	out = binary.BigEndian.AppendUint32(out, 1700000000)
	out = binary.BigEndian.AppendUint32(out, 1700000000)
	return out
}

func TestSFTP_WindowsWireAlignmentAndDriveRoots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	winSrv := newWireRecordSFTPServer("/C:/Users/wentf")
	winSrv.nodes["/C:/"] = &wireStubNode{isDir: true}
	winSrv.nodes["/C:/Users"] = &wireStubNode{isDir: true}
	winSrv.nodes["/C:/Users/wentf/Desktop"] = &wireStubNode{isDir: true}
	winCli := openWireRecordSFTPClient(t, winSrv)
	defer func() { _ = winCli.Close() }()

	for _, raw := range []string{"c:/Users/wentf/Desktop", "C:/", "/C:/"} {
		if _, err := winCli.Stat(ctx, mustParseRemotePath(t, raw)); err != nil {
			t.Fatalf("Stat(%q): %v", raw, err)
		}
	}
	if err := winCli.MkdirAll(ctx, mustParseRemotePath(t, "C:/Users/ops/new"), 0o755); err != nil {
		t.Fatalf("MkdirAll(C:/Users/ops/new): %v", err)
	}
	if err := winCli.MkdirAll(ctx, mustParseRemotePath(t, "C:/"), 0o755); err != nil {
		t.Fatalf("MkdirAll(C:/): %v", err)
	}
	ws, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if err != nil {
		t.Fatalf("NewRemoteWriteSpec: %v", err)
	}
	assertWinDriveRootGuards(t, ctx, winCli, ws)
	if _, err := winCli.WriteFileAtomic(ctx, mustParseRemotePath(t, "c:/foo.txt"), ws, bytes.NewReader([]byte("win"))); err != nil {
		t.Fatalf("WriteFileAtomic(c:/foo.txt): %v", err)
	}
	assertWinWireRequests(t, winSrv.snapshotReqs())
}

func assertWinDriveRootGuards(t *testing.T, ctx context.Context, cli *sftp.Client, ws ports.RemoteWriteSpec) {
	t.Helper()
	if _, err := cli.WriteFileAtomic(ctx, mustParseRemotePath(t, "C:/"), ws, bytes.NewReader([]byte("x"))); !errors.Is(err, ports.ErrRemoteIsDir) {
		t.Fatalf("WriteFileAtomic(C:/) = %v, want ErrRemoteIsDir", err)
	}
	if err := cli.Remove(ctx, mustParseRemotePath(t, "C:/")); !errors.Is(err, ports.ErrRemoteIsDir) {
		t.Fatalf("Remove(C:/) = %v, want ErrRemoteIsDir", err)
	}
	if err := cli.RemoveDir(ctx, mustParseRemotePath(t, "/C:/")); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("RemoveDir(/C:/) = %v, want ErrPermissionDenied", err)
	}
}

func TestSFTP_POSIXNamespaceIsolationNoWindowsRewrite(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	posixSrv := newWireRecordSFTPServer("/home/alice")
	posixSrv.nodes["/etc/hosts"] = &wireStubNode{data: []byte("127.0.0.1")}
	posixSrv.nodes["x:/shadow"] = &wireStubNode{data: []byte("secret")}
	posixCli := openWireRecordSFTPClient(t, posixSrv)
	defer func() { _ = posixCli.Close() }()

	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, "/etc/hosts")); err != nil {
		t.Fatalf("POSIX Stat(/etc/hosts): %v", err)
	}
	if slices.ContainsFunc(posixSrv.snapshotReqs(), func(r wireReqRecord) bool { return r.pktType == fxpRealpath }) {
		t.Fatal("普通 POSIX 路径不应触发额外 RealPath 探测")
	}
	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, "x:/shadow")); err != nil {
		t.Fatalf("POSIX Stat(x:/shadow): %v", err)
	}
	reqs := posixSrv.snapshotReqs()
	if slices.ContainsFunc(reqs, func(r wireReqRecord) bool {
		return strings.HasPrefix(r.path1, "/X:") || strings.HasPrefix(r.path1, "/x:")
	}) {
		t.Fatalf("POSIX 服务端不得将 x:/shadow 改写为盘符线路径: %+v", reqs)
	}
	if !slices.ContainsFunc(reqs, func(r wireReqRecord) bool { return r.pktType == fxpStat && r.path1 == "x:/shadow" }) {
		t.Fatalf("POSIX 服务端必须原样在线缆上发送 x:/shadow: %+v", reqs)
	}
}

func assertWinWireRequests(t *testing.T, reqs []wireReqRecord) {
	t.Helper()
	if slices.ContainsFunc(reqs, func(r wireReqRecord) bool {
		return r.path1 == "C:" || r.path1 == "/C:" || r.path1 == "c:/Users/wentf/Desktop"
	}) {
		t.Fatalf("Win32-OpenSSH 线路径禁止发送裸/小写盘符路径: %+v", reqs)
	}
	sawRootStat := slices.ContainsFunc(reqs, func(r wireReqRecord) bool { return r.pktType == fxpStat && r.path1 == "/C:/" })
	sawDesktopStat := slices.ContainsFunc(reqs, func(r wireReqRecord) bool { return r.pktType == fxpStat && r.path1 == "/C:/Users/wentf/Desktop" })
	sawTmpUnderC := slices.ContainsFunc(reqs, func(r wireReqRecord) bool {
		return r.pktType == fxpExtended && strings.HasPrefix(r.path1, "/C:/.xops-tmp-") && r.path2 == "/C:/foo.txt"
	})
	if !sawRootStat || !sawDesktopStat || !sawTmpUnderC {
		t.Fatalf("Windows 线路径核验缺失: rootStat=%v desktopStat=%v tmpUnderC=%v reqs=%+v", sawRootStat, sawDesktopStat, sawTmpUnderC, reqs)
	}
	var mkdirs []string
	for _, r := range reqs {
		if r.pktType == fxpMkdir {
			mkdirs = append(mkdirs, r.path1)
		}
	}
	if !slices.Equal(mkdirs, []string{"/C:/Users/ops", "/C:/Users/ops/new"}) {
		t.Fatalf("MkdirAll 应跳过盘符根，实际 MKDIR=%v", mkdirs)
	}
}

func TestSFTP_SysFSDeferredSizePrecheckAndStrictRegularLimit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	lim1024, err := ports.NewReadLimits(1024)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}

	srv := newWireRecordSFTPServer("/home/alice")
	srv.nodes["/sys/devices/system/cpu/online"] = &wireStubNode{reportedSize: 4096, data: []byte("0-15\n")}
	srv.nodes["/sys/big"] = &wireStubNode{reportedSize: 4096, data: bytes.Repeat([]byte("a"), 2048)}
	srv.nodes["/tmp/regular_4k"] = &wireStubNode{reportedSize: 4096, data: []byte("small")}
	cli := openWireRecordSFTPClient(t, srv)
	defer func() { _ = cli.Close() }()

	var got []byte
	var gotFstat int64
	if err := cli.WithReadFile(ctx, mustParseRemotePath(t, "/sys/devices/system/cpu/online"), lim1024, func(r io.Reader, size int64) error {
		gotFstat = size
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	}); err != nil {
		t.Fatalf("sysfs WithReadFile(max_bytes=1024) 失败: %v", err)
	}
	if gotFstat != 4096 || string(got) != "0-15\n" {
		t.Fatalf("sysfs 读结果异常: fstat=%d data=%q", gotFstat, got)
	}

	err = cli.WithReadFile(ctx, mustParseRemotePath(t, "/sys/big"), lim1024, func(r io.Reader, _ int64) error {
		_, rErr := io.ReadAll(r)
		return rErr
	})
	if !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("sysfs 实读超限 = %v, want ErrLimitExceeded", err)
	}

	called := false
	err = cli.WithReadFile(ctx, mustParseRemotePath(t, "/tmp/regular_4k"), lim1024, func(io.Reader, int64) error {
		called = true
		return nil
	})
	if !errors.Is(err, ports.ErrLimitExceeded) || called {
		t.Fatalf("常规路径超限预检失败: err=%v called=%v", err, called)
	}

	winSrv := newWireRecordSFTPServer("/C:/Users/wentf")
	winSrv.nodes["/sys/devices/system/cpu/online"] = &wireStubNode{reportedSize: 4096, data: []byte("0-15\n")}
	winCli := openWireRecordSFTPClient(t, winSrv)
	defer func() { _ = winCli.Close() }()
	winCalled := false
	err = winCli.WithReadFile(ctx, mustParseRemotePath(t, "/sys/devices/system/cpu/online"), lim1024, func(io.Reader, int64) error {
		winCalled = true
		return nil
	})
	if !errors.Is(err, ports.ErrLimitExceeded) || winCalled {
		t.Fatalf("未预热 Windows 客户端 /sys/** 不应延迟预检: err=%v called=%v", err, winCalled)
	}

	srv.nodes["/sys/evil"] = &wireStubNode{reportedSize: 4096, data: []byte("etc")}
	srv.realpathMap["/sys/evil"] = "/etc/file_4096"
	evilCalled := false
	err = cli.WithReadFile(ctx, mustParseRemotePath(t, "/sys/evil"), lim1024, func(io.Reader, int64) error {
		evilCalled = true
		return nil
	})
	if !errors.Is(err, ports.ErrLimitExceeded) || evilCalled {
		t.Fatalf("/sys/evil -> /etc/file_4096 必须前置拒载: err=%v called=%v", err, evilCalled)
	}
	srv.nodes["/sys/class/net/lo/mtu"] = &wireStubNode{reportedSize: 4096, data: []byte("65536\n")}
	srv.realpathMap["/sys/class/net/lo/mtu"] = "/sys/devices/virtual/net/lo/mtu"
	var mtu []byte
	if err := cli.WithReadFile(ctx, mustParseRemotePath(t, "/sys/class/net/lo/mtu"), lim1024, func(r io.Reader, _ int64) error {
		var rErr error
		mtu, rErr = io.ReadAll(r)
		return rErr
	}); err != nil || string(mtu) != "65536\n" {
		t.Fatalf("合法内部 sysfs 软链读取失败: mtu=%q err=%v", mtu, err)
	}
}

func TestSFTP_WindowsRejectsDisallowedWirePathsAndPOSIXPreservesLiterals(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	winSrv := newWireRecordSFTPServer("/C:/Users/wentf")
	winCli := openWireRecordSFTPClient(t, winSrv)
	defer func() { _ = winCli.Close() }()
	disallowed := []struct {
		raw        string
		wantReason domi18n.MessageID
	}{
		{`\Windows\System32\drivers\etc\hosts`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:\Users\wentf\link\hosts`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:\`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:Windows`, domi18n.KeyPathalgReasonDriveRelative},
		{`\\?\Volume{1234}\Windows`, domi18n.KeyPathalgReasonWinBackslash},
		{`//?/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/??/Volume{1234}`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Device/HarddiskVolume1/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/DosDevices/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Global??/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/GLOBALROOT/Device/x`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/GLOBAL/foo`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`../Device/HarddiskVolume1`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`../../Global??/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Volume{1234}/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`Volume{1234}/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`C:/Users/wentf/a:ads`, domi18n.KeyPathalgReasonWinADSColon},
		{`sub/file:ads`, domi18n.KeyPathalgReasonWinADSColon},
	}
	for _, tc := range disallowed {
		_, err := winCli.Stat(ctx, mustParseRemotePath(t, tc.raw))
		if !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("Windows Stat(%q) = %v, want ErrInvalidArgument", tc.raw, err)
		}
		assertWinWireReasonKey(t, tc.raw, err, tc.wantReason)
		if strings.Contains(err.Error(), "symbolic link target") {
			t.Fatalf("Windows Stat(%q) 不得误用软链诊断词条: %v", tc.raw, err)
		}
	}
	for _, r := range winSrv.snapshotReqs() {
		if r.pktType != fxpRealpath || r.path1 != "." {
			t.Fatalf("受禁 Windows 路径不得发送到远端线缆: %+v", r)
		}
	}

	posixSrv := newWireRecordSFTPServer("/home/alice")
	posixSrv.nodes[`foo\bar`] = &wireStubNode{data: []byte("bs")}
	posixSrv.nodes[`/tmp/a:b`] = &wireStubNode{data: []byte("colon")}
	posixSrv.nodes[`/GLOBAL/foo`] = &wireStubNode{data: []byte("global")}
	posixSrv.nodes[`../Device/HarddiskVolume1`] = &wireStubNode{data: []byte("dev")}
	posixCli := openWireRecordSFTPClient(t, posixSrv)
	defer func() { _ = posixCli.Close() }()
	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, `foo\bar`)); err != nil {
		t.Fatalf("POSIX Stat(foo\\bar): %v", err)
	}
	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, `/tmp/a:b`)); err != nil {
		t.Fatalf("POSIX Stat(/tmp/a:b): %v", err)
	}
	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, `/GLOBAL/foo`)); err != nil {
		t.Fatalf("POSIX Stat(/GLOBAL/foo): %v", err)
	}
	if _, err := posixCli.Stat(ctx, mustParseRemotePath(t, `../Device/HarddiskVolume1`)); err != nil {
		t.Fatalf("POSIX Stat(../Device/HarddiskVolume1): %v", err)
	}

	// Cold-cache Win32 clients: each path must trigger needsWinNamespaceCheck before any prior Win32 op.
	for _, coldRaw := range []string{`/GLOBAL/foo`, `../Device/HarddiskVolume1`, `../../Global??/C:/Windows`} {
		coldSrv := newWireRecordSFTPServer("/C:/Users/wentf")
		coldCli := openWireRecordSFTPClient(t, coldSrv)
		_, err := coldCli.Stat(ctx, mustParseRemotePath(t, coldRaw))
		_ = coldCli.Close()
		if !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("Cold-cache Windows Stat(%q) = %v, want ErrInvalidArgument", coldRaw, err)
		}
		assertWinWireReasonKey(t, coldRaw, err, domi18n.KeyPathalgReasonDisallowedPfx)
		for _, r := range coldSrv.snapshotReqs() {
			if r.pktType != fxpRealpath || r.path1 != "." {
				t.Fatalf("Cold-cache 受禁 Windows 路径 %q 不得发送到远端线缆: %+v", coldRaw, r)
			}
		}
	}
}

func assertWinWireReasonKey(t *testing.T, raw string, err error, want domi18n.MessageID) {
	t.Helper()
	node, ok := domi18n.InspectNode(err)
	if !ok || node.Message.ID() != domi18n.KeyCommonPathForbidden {
		t.Fatalf("path %q 期望 KeyCommonPathForbidden 节点，实际 ok=%v id=%q err=%v", raw, ok, node.Message.ID(), err)
	}
	param, hasReason := node.Message.ParamByKey("reason")
	reasonMsg, isMsg := param.MessageVal()
	if !hasReason || !isMsg || reasonMsg.ID() != want {
		t.Fatalf("path %q reason 键失配: got=%q want=%q err=%v", raw, reasonMsg.ID(), want, err)
	}
	if !strings.Contains(err.Error(), domi18n.CanonicalFallback(want)) {
		t.Fatalf("path %q 错误文案缺少规范英文原因 %q: got=%q", raw, domi18n.CanonicalFallback(want), err.Error())
	}
}
