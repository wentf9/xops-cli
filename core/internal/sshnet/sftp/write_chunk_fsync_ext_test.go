package sftp_test

import (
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
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
)

type writeChunkOrderServer struct {
	mu           sync.Mutex
	failClose    bool
	fsyncStatus  uint32
	ops          []string
	writtenBytes []byte
}

func (s *writeChunkOrderServer) record(op string) {
	s.mu.Lock()
	s.ops = append(s.ops, op)
	s.mu.Unlock()
}

func (s *writeChunkOrderServer) snapshot() ([]string, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ops), slices.Clone(s.writtenBytes)
}

func (s *writeChunkOrderServer) serve(conn io.ReadWriteCloser) {
	defer func() { _ = conn.Close() }()
	for {
		pktType, payload, err := readTestPkt(conn)
		if err != nil {
			return
		}
		if pktType == fxpInit {
			ver := binary.BigEndian.AppendUint32(nil, 3)
			ver = appendTestStr(appendTestStr(ver, "fsync@openssh.com"), "1")
			if writeTestPkt(conn, fxpVersion, ver) != nil {
				return
			}
			continue
		}
		if len(payload) < 4 {
			return
		}
		reqID := binary.BigEndian.Uint32(payload[:4])
		respType, respBody := s.dispatch(pktType, reqID, payload[4:])
		if writeTestPkt(conn, respType, respBody) != nil {
			return
		}
	}
}

func (s *writeChunkOrderServer) dispatch(pktType byte, reqID uint32, body []byte) (byte, []byte) {
	switch pktType {
	case fxpLstat:
		s.record("lstat")
		return buildStatusPkt(reqID, fxNoSuchFile, "missing")
	case fxpOpen:
		s.record("open")
		out := binary.BigEndian.AppendUint32(nil, reqID)
		return fxpHandle, appendTestStr(out, "h1")
	case fxpFstat:
		s.record("fstat")
		out := binary.BigEndian.AppendUint32(nil, reqID)
		out = binary.BigEndian.AppendUint32(out, 0x00000004) // permissions flag
		out = binary.BigEndian.AppendUint32(out, 0o100600)   // regular file
		return fxpAttrs, out
	case fxpWrite:
		s.record("write")
		_, rest, ok := readTestStr(body)
		if ok && len(rest) >= 8 {
			data, _, okD := readTestStr(rest[8:])
			if okD {
				s.mu.Lock()
				s.writtenBytes = append(s.writtenBytes, []byte(data)...)
				s.mu.Unlock()
			}
		}
		return buildStatusPkt(reqID, fxOK, "")
	case fxpExtended:
		extName, _, _ := readTestStr(body)
		s.record("ext:" + extName)
		if s.fsyncStatus != 0 {
			return buildStatusPkt(reqID, s.fsyncStatus, "injected fsync status")
		}
		return buildStatusPkt(reqID, fxOK, "")
	case fxpClose:
		s.record("close")
		if s.failClose {
			return buildStatusPkt(reqID, fxFailure, "close flush failed")
		}
		return buildStatusPkt(reqID, fxOK, "")
	default:
		return buildStatusPkt(reqID, fxUnsupported, "unsupported")
	}
}

func openWriteChunkOrderClient(t *testing.T, srv *writeChunkOrderServer) *sftp.Client {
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

func TestSFTP_WriteChunkCallsFsyncBeforeCloseAndSurfacesCloseError(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("fsync_called_after_write_before_close", func(t *testing.T) {
		srv := &writeChunkOrderServer{}
		cli := openWriteChunkOrderClient(t, srv)
		defer func() { _ = cli.Close() }()

		err := cli.WriteChunk(ctx, mustParseRemotePath(t, "/stage/chunk.part"), 0, strings.NewReader("hello"), 5)
		if err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
		ops, got := srv.snapshot()
		wantOps := []string{"lstat", "open", "fstat", "write", "ext:fsync@openssh.com", "close"}
		if !slices.Equal(ops, wantOps) || string(got) != "hello" {
			t.Fatalf("WriteChunk wire sequence = (%v, %q), want (%v, %q)", ops, got, wantOps, "hello")
		}
	})

	t.Run("close_error_after_write_is_surfaced", func(t *testing.T) {
		srv := &writeChunkOrderServer{failClose: true}
		cli := openWriteChunkOrderClient(t, srv)
		defer func() { _ = cli.Close() }()

		err := cli.WriteChunk(ctx, mustParseRemotePath(t, "/stage/closefail.part"), 0, strings.NewReader("world"), 5)
		if err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("WriteChunk expected server close failure error, got %v", err)
		}
	})

	t.Run("fsync_io_failure_is_surfaced_while_op_unsupported_is_tolerated", func(t *testing.T) {
		srvFail := &writeChunkOrderServer{fsyncStatus: fxFailure}
		cliFail := openWriteChunkOrderClient(t, srvFail)
		defer func() { _ = cliFail.Close() }()
		if err := cliFail.WriteChunk(ctx, mustParseRemotePath(t, "/stage/fsyncfail.part"), 0, strings.NewReader("io"), 2); err == nil {
			t.Fatal("WriteChunk must surface fsync FX_FAILURE (I/O error)")
		}

		srvUnsup := &writeChunkOrderServer{fsyncStatus: fxUnsupported}
		cliUnsup := openWriteChunkOrderClient(t, srvUnsup)
		defer func() { _ = cliUnsup.Close() }()
		if err := cliUnsup.WriteChunk(ctx, mustParseRemotePath(t, "/stage/fsyncunsup.part"), 0, strings.NewReader("ok"), 2); err != nil {
			t.Fatalf("WriteChunk should tolerate fsync FX_OP_UNSUPPORTED, got %v", err)
		}
	})
}
