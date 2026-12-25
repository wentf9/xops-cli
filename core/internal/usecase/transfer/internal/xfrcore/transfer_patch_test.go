package xfrcore

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestFuzzyPatch_CRLFPreservationAndIdentityDedent(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name    string
		content string
		oldText string
		newText string
		want    string
	}{
		{
			name:    "crlf_preserved_on_multiline_lf_newText",
			content: "a\r\nb\r\nc\r\n",
			oldText: "a\nb",
			newText: "x\ny",
			want:    "x\r\ny\r\nc\r\n",
		},
		{
			name:    "crlf_preserved_on_eof_single_line_window",
			content: "a\r\nb",
			oldText: "b",
			newText: "x\ny",
			want:    "a\r\nx\r\ny",
		},
		{
			name:    "identity_edit_dedented_block",
			content: "        inner()\n    }\n",
			oldText: "        inner()\n    }",
			newText: "        inner()\n    }",
			want:    "        inner()\n    }\n",
		},
		{
			name:    "identity_edit_mixed_tab_and_space",
			content: "\ta\n  b\n",
			oldText: "\ta\n  b",
			newText: "\ta\n  b",
			want:    "\ta\n  b\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ed, err := NewTextEditWithOptions(tc.oldText, tc.newText, TextEditOptions{FuzzyIndent: true})
			if err != nil {
				t.Fatalf("NewTextEditWithOptions: %v", err)
			}
			got, reps, err := ApplyTextEdits(tc.content, []TextEdit{ed})
			if err != nil {
				t.Fatalf("ApplyTextEdits: %v", err)
			}
			if reps != 1 || got != tc.want {
				t.Fatalf("got=%q (reps=%d), want=%q", got, reps, tc.want)
			}
		})
	}
}

func TestChunksAndCalcResumeOffset_NonPositiveGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	for _, badChunk := range []int64{0, -4096} {
		_, err := CalcResumeOffset(4096, badChunk, true, func() (int64, bool, error) {
			return 4096, true, nil
		}, func() error { return nil })
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("CalcResumeOffset(chunkSize=%d) = %v, want ErrInvalidRequest", badChunk, err)
		}
	}

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	scoped := sim.NewSimScopedRootFS(clk)
	rootDir, _ := pathalg.ParseLocalDir("/work")
	_ = scoped.EnsureRoot(rootDir, 0o700)
	stageRemote, _ := pathalg.ParseRemotePath("/stage.part")
	stageLocal, _ := pathalg.ParseLocalRootedDest("stage.part")
	ws, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, _ = rfs.WriteFileAtomic(ctx, stageRemote, ws, bytes.NewReader([]byte("abcd")))

	for _, tc := range []struct {
		name      string
		chunkSize int64
		conc      int
	}{
		{"zero_chunk", 0, 2},
		{"neg_chunk", -1, 2},
		{"zero_conc", 4096, 0},
		{"neg_conc", 4096, -2},
	} {
		t.Run("upload_"+tc.name, func(t *testing.T) {
			_, _, _, err := StreamUploadChunks(ctx, rfs, nil, bytes.NewReader([]byte("abcd")), 4, 0, UploadChunkParams{
				StagePath: stageRemote, ChunkSize: tc.chunkSize, Concurrency: tc.conc,
			})
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("StreamUploadChunks(%s) = %v, want ErrInvalidRequest", tc.name, err)
			}
		})
		t.Run("download_"+tc.name, func(t *testing.T) {
			err := scoped.WithRoot(rootDir, func(root ports.RootHandle) error {
				_, dErr := StreamDownloadChunks(ctx, rfs, root, nil, stageLocal, 4, 0, DownloadChunkParams{
					RemoteSource: stageRemote, RemotePerm: 0o600, ChunkSize: tc.chunkSize, Concurrency: tc.conc,
				})
				return dErr
			})
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("StreamDownloadChunks(%s) = %v, want ErrInvalidRequest", tc.name, err)
			}
		})
	}

	for _, badChunk := range []int64{0, -1} {
		_, _, err := StreamRemoteToRemoteFile(ctx, rfs, rfs, nil, RelayFileStreamParams{
			SrcPath: stageRemote, DstPath: stageRemote, StagePath: stageRemote, Size: 4, ChunkSize: badChunk,
		})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("StreamRemoteToRemoteFile(chunkSize=%d) = %v, want ErrInvalidRequest", badChunk, err)
		}
	}
}

func TestRemotePathDepthAndCompareBottomUp(t *testing.T) {
	defer goleak.VerifyNone(t)

	mustP := func(raw string) pathalg.RemotePath {
		t.Helper()
		p, err := pathalg.ParseRemotePath(raw)
		if err != nil {
			t.Fatalf("ParseRemotePath(%q): %v", raw, err)
		}
		return p
	}
	depths := []struct {
		raw  string
		want int
	}{
		{"/", 0}, {".", 0}, {"/a", 1}, {"a", 1}, {"/a/b", 2}, {"a/b", 2}, {"/C:", 1}, {"/C:/a", 2},
	}
	for _, tc := range depths {
		if got := RemotePathDepth(mustP(tc.raw)); got != tc.want {
			t.Fatalf("RemotePathDepth(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	dirs := []pathalg.RemotePath{mustP("/"), mustP("/b"), mustP("/a/c"), mustP("/a")}
	slices.SortFunc(dirs, CompareRemotePathBottomUp)
	wantOrder := []string{"/a/c", "/a", "/b", "/"}
	gotOrder := make([]string, len(dirs))
	for i, d := range dirs {
		gotOrder[i] = d.String()
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("CompareRemotePathBottomUp order = %v, want %v", gotOrder, wantOrder)
	}
}
