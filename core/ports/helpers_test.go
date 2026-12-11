package ports_test

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type captureDiagSink struct {
	recs []ports.DiagnosticRecord
}

func (c *captureDiagSink) Emit(_ context.Context, rec ports.DiagnosticRecord) {
	c.recs = append(c.recs, rec)
}

func TestPortsHelpers_MCPLimitsAndRevision(t *testing.T) {
	if ports.MCPMinHTTPChunkSize != 4<<10 || ports.MCPMaxMessageBytes != 32<<20 || ports.MCPMaxAuthConcurrency != 4096 {
		t.Fatal("MCP limit constants mismatch")
	}
	optNone, err := ports.ParseOptionalRevision("   ")
	if err != nil || optNone.IsSome() {
		t.Fatalf("ParseOptionalRevision(blank) = (%v, %v)", optNone, err)
	}
	optRev, err := ports.ParseOptionalRevision("rev-42")
	rev, hasRev := optRev.Get()
	if err != nil || !hasRev || rev.String() != "rev-42" {
		t.Fatalf("ParseOptionalRevision(rev-42) = (%v, %v)", optRev, err)
	}
	if _, err := ports.ParseOptionalRevision("bad rev"); !errors.Is(err, ports.ErrInvalidRevision) {
		t.Fatalf("ParseOptionalRevision(bad rev) = %v, want ErrInvalidRevision", err)
	}
}

func TestPortsHelpers_EmitDiagnostic(t *testing.T) {
	sink := &captureDiagSink{}
	tid, err := security.ParseTraceID("trace-1")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	ports.EmitDiagnostic(context.Background(), nil, 1, "test", algebraic.None[security.TraceID](), "h1", "ignored")
	ports.EmitDiagnostic(context.Background(), sink, 1, "test", algebraic.Some(tid), "h1", "")
	ports.EmitDiagnostic(context.Background(), sink, 2, "test", algebraic.Some(tid), "h1", "hello diag")
	if len(sink.recs) != 1 || sink.recs[0].Message() != "hello diag" || sink.recs[0].Level() != 2 {
		t.Fatalf("EmitDiagnostic captured = %+v", sink.recs)
	}
}

func TestPortsHelpers_ValidatePrivateKeyFileInfo(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	reg600 := mustLocalFileInfo(t, "id_ed25519", 100, 0o600, ts)
	reg644 := mustLocalFileInfo(t, "id_ed25519", 100, 0o644, ts)
	dirInfo := mustLocalFileInfo(t, "keys", 0, fs.ModeDir|0o700, ts)
	symInfo := mustLocalFileInfo(t, "id_link", 0, fs.ModeSymlink|0o600, ts)
	var zeroInfo ports.LocalFileInfo
	if err := ports.ValidatePrivateKeyFileInfo(zeroInfo, true); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero LocalFileInfo = %v", err)
	}
	if err := ports.ValidatePrivateKeyFileInfo(symInfo, true); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink = %v", err)
	}
	if err := ports.ValidatePrivateKeyFileInfo(dirInfo, true); !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("dir = %v", err)
	}
	if err := ports.ValidatePrivateKeyFileInfo(reg644, true); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("0644 unix = %v", err)
	}
	if err := ports.ValidatePrivateKeyFileInfo(reg644, false); err != nil {
		t.Fatalf("0644 non-unix = %v", err)
	}
	if err := ports.ValidatePrivateKeyFileInfo(reg600, true); err != nil {
		t.Fatalf("0600 unix = %v", err)
	}
}

func mustLocalFileInfo(t *testing.T, name string, size int64, mode fs.FileMode, ts time.Time) ports.LocalFileInfo {
	t.Helper()
	info, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: name, Size: size, Mode: mode, ModTime: ts})
	if err != nil {
		t.Fatalf("NewLocalFileInfo(%s): %v", name, err)
	}
	return info
}
