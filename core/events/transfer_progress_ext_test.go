package events_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
)

func mustDualProgressMeta(t *testing.T) (events.EventMeta, security.OperationID) {
	t.Helper()
	traceID, err := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	opID, err := security.ParseOperationID("op-dual-progress-001")
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:     traceID,
		OperationID: algebraic.Some(opID),
		Seq:         1,
		OccurredAt:  time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("NewEventMeta: %v", err)
	}
	return meta, opID
}

func TestTransferProgressEvent_DualProgressCodecAndBackwardCompat(t *testing.T) {
	meta, opID := mustDualProgressMeta(t)
	elapsed := algebraic.FromStdDuration(2 * time.Second)

	single, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:             meta,
		TransferID:       opID,
		Direction:        fsm.TransferDirectionUpload,
		BytesTransferred: 512,
		TotalBytes:       1024,
		Elapsed:          elapsed,
	})
	if err != nil {
		t.Fatalf("NewTransferProgressEvent(single): %v", err)
	}
	rawSingle, err := events.MarshalEvent(single)
	if err != nil {
		t.Fatalf("MarshalEvent(single): %v", err)
	}
	for _, omitted := range []string{"file_path", "file_bytes_transferred", "file_total_bytes", "files_completed", "files_total"} {
		if strings.Contains(string(rawSingle), omitted) {
			t.Fatalf("单文件零值事件不应输出字段 %q: %s", omitted, string(rawSingle))
		}
	}
	decodedSingle, err := events.UnmarshalEvent(rawSingle)
	if err != nil || !events.EqualEvent(single, decodedSingle) {
		t.Fatalf("旧格式单文件解码不匹配: err=%v equal=%v", err, events.EqualEvent(single, decodedSingle))
	}

	multi, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:                 meta,
		TransferID:           opID,
		Direction:            fsm.TransferDirectionDownload,
		BytesTransferred:     4096,
		TotalBytes:           8192,
		ChunksCompleted:      4,
		Elapsed:              elapsed,
		RateBytesPerSec:      2048,
		Stage:                "transfer",
		FilePath:             "sub/dir/app.tar.gz\r\n\x00",
		FileBytesTransferred: 1024,
		FileTotalBytes:       2048,
		FilesCompleted:       2,
		FilesTotal:           5,
	})
	if err != nil {
		t.Fatalf("NewTransferProgressEvent(multi): %v", err)
	}
	if multi.FilePath() != `sub/dir/app.tar.gz\r\n\x00` || multi.FileBytesTransferred() != 1024 ||
		multi.FileTotalBytes() != 2048 || multi.FilesCompleted() != 2 || multi.FilesTotal() != 5 {
		t.Fatalf("双进度访问器不符: path=%q fbytes=%d/%d files=%d/%d",
			multi.FilePath(), multi.FileBytesTransferred(), multi.FileTotalBytes(), multi.FilesCompleted(), multi.FilesTotal())
	}
	rawMulti, err := events.MarshalEvent(multi)
	if err != nil {
		t.Fatalf("MarshalEvent(multi): %v", err)
	}
	decodedMulti, err := events.UnmarshalEvent(rawMulti)
	if err != nil || !events.EqualEvent(multi, decodedMulti) {
		t.Fatalf("双进度往返解码失败: err=%v equal=%v", err, events.EqualEvent(multi, decodedMulti))
	}
	if events.EqualEvent(single, multi) {
		t.Fatal("单文件与双进度事件 EqualEvent 必须为 false")
	}
	assertDualProgressEqualSensitivity(t, meta, opID, elapsed, multi)
}

func assertDualProgressEqualSensitivity(
	t *testing.T,
	meta events.EventMeta,
	opID security.OperationID,
	elapsed algebraic.Duration,
	base *events.TransferProgressEvent,
) {
	t.Helper()
	variants := []events.TransferProgressSpec{
		{
			Meta:                 meta,
			TransferID:           opID,
			Direction:            fsm.TransferDirectionDownload,
			BytesTransferred:     4096,
			TotalBytes:           8192,
			ChunksCompleted:      4,
			Elapsed:              elapsed,
			RateBytesPerSec:      2048,
			Stage:                "transfer",
			FilePath:             "other.bin",
			FileBytesTransferred: 1024,
			FileTotalBytes:       2048,
			FilesCompleted:       2,
			FilesTotal:           5,
		},
		{
			Meta:                 meta,
			TransferID:           opID,
			Direction:            fsm.TransferDirectionDownload,
			BytesTransferred:     4096,
			TotalBytes:           8192,
			ChunksCompleted:      4,
			Elapsed:              elapsed,
			RateBytesPerSec:      2048,
			Stage:                "transfer",
			FilePath:             "sub/dir/app.tar.gz\r\n\x00",
			FileBytesTransferred: 1025,
			FileTotalBytes:       2048,
			FilesCompleted:       2,
			FilesTotal:           5,
		},
		{
			Meta:                 meta,
			TransferID:           opID,
			Direction:            fsm.TransferDirectionDownload,
			BytesTransferred:     4096,
			TotalBytes:           8192,
			ChunksCompleted:      4,
			Elapsed:              elapsed,
			RateBytesPerSec:      2048,
			Stage:                "transfer",
			FilePath:             "sub/dir/app.tar.gz\r\n\x00",
			FileBytesTransferred: 1024,
			FileTotalBytes:       4096,
			FilesCompleted:       2,
			FilesTotal:           5,
		},
		{
			Meta:                 meta,
			TransferID:           opID,
			Direction:            fsm.TransferDirectionDownload,
			BytesTransferred:     4096,
			TotalBytes:           8192,
			ChunksCompleted:      4,
			Elapsed:              elapsed,
			RateBytesPerSec:      2048,
			Stage:                "transfer",
			FilePath:             "sub/dir/app.tar.gz\r\n\x00",
			FileBytesTransferred: 1024,
			FileTotalBytes:       2048,
			FilesCompleted:       3,
			FilesTotal:           5,
		},
		{
			Meta:                 meta,
			TransferID:           opID,
			Direction:            fsm.TransferDirectionDownload,
			BytesTransferred:     4096,
			TotalBytes:           8192,
			ChunksCompleted:      4,
			Elapsed:              elapsed,
			RateBytesPerSec:      2048,
			Stage:                "transfer",
			FilePath:             "sub/dir/app.tar.gz\r\n\x00",
			FileBytesTransferred: 1024,
			FileTotalBytes:       2048,
			FilesCompleted:       2,
			FilesTotal:           6,
		},
	}
	for i, spec := range variants {
		other, err := events.NewTransferProgressEvent(spec)
		if err != nil {
			t.Fatalf("variant[%d] 构造失败: %v", i, err)
		}
		if events.EqualEvent(base, other) {
			t.Fatalf("variant[%d] 修改新字段后 EqualEvent 仍返回 true", i)
		}
	}
}

func TestTransferProgressEvent_DualProgressValidationAndFailClosed(t *testing.T) {
	meta, opID := mustDualProgressMeta(t)
	elapsed := algebraic.ZeroDuration()

	if _, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta: meta, TransferID: opID, Direction: fsm.TransferDirectionUpload, Elapsed: elapsed,
		FileBytesTransferred: 200, FileTotalBytes: 100,
	}); !errors.Is(err, events.ErrInvalidEvent) {
		t.Fatalf("单文件已传字节超总额期望 ErrInvalidEvent，实际 %v", err)
	}
	if _, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta: meta, TransferID: opID, Direction: fsm.TransferDirectionUpload, Elapsed: elapsed,
		FilesCompleted: 6, FilesTotal: 5,
	}); !errors.Is(err, events.ErrInvalidEvent) {
		t.Fatalf("已完成文件数超总数期望 ErrInvalidEvent，实际 %v", err)
	}
	unknownTotal, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta: meta, TransferID: opID, Direction: fsm.TransferDirectionUpload, Elapsed: elapsed,
		FilePath: "stream.dat", FileBytesTransferred: 512, FilesCompleted: 3,
	})
	if err != nil || !unknownTotal.IsValid() {
		t.Fatalf("Total=0 流式双进度应合法: err=%v", err)
	}

	var nilEv *events.TransferProgressEvent
	if nilEv.FilePath() != "" || nilEv.FileBytesTransferred() != 0 || nilEv.FileTotalBytes() != 0 ||
		nilEv.FilesCompleted() != 0 || nilEv.FilesTotal() != 0 {
		t.Fatal("nil *TransferProgressEvent 访问器必须 fail-closed 返回零值")
	}
}
