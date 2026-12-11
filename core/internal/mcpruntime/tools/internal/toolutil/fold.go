package toolutil

import (
	"bytes"
	"fmt"
	"math"
	"sync"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
)

const (
	DefaultExecMaxInlineBytes uint64 = 16 * 1024
	MinExecMaxInlineBytes     uint64 = 1024
	MaxExecMaxInlineBytes     uint64 = 256 * 1024
	MaxLocalArtifactBytes     int    = wirecodec.MaxLocalArtifactBytes
	ExecFoldPreviewHalfBytes  int    = 4096

	SpillModeLocalArtifact = "local_artifact"
	SpillModeRemoteCache   = "remote_cache"
	SpillModeTruncateOnly  = "truncate_only"

	foldSeparator = "\n... [output folded] ...\n"
)

func ParseExecFoldOptions(maxInlineOpt algebraic.Option[uint64], rawMode string) (uint64, string, error) {
	maxInline := DefaultExecMaxInlineBytes
	if v, ok := maxInlineOpt.Get(); ok {
		if v < MinExecMaxInlineBytes || v > MaxExecMaxInlineBytes {
			return 0, "", fmt.Errorf("%w: max_inline_bytes value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, MinExecMaxInlineBytes, MaxExecMaxInlineBytes)
		}
		maxInline = v
	}
	mode := rawMode
	if mode == "" {
		mode = SpillModeLocalArtifact
	}
	switch mode {
	case SpillModeLocalArtifact, SpillModeRemoteCache, SpillModeTruncateOnly:
		return maxInline, mode, nil
	default:
		return 0, "", fmt.Errorf("%w: spill_mode is invalid", protocol.ErrInvalidParams)
	}
}

type ExecCaptureBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	tail       []byte
	tailCap    int
	limit      int
	totalBytes uint64
	newlines   uint64
	lastByte   byte
	hasBytes   bool
	truncated  bool
}

func NewExecCaptureBuffer(limit int) *ExecCaptureBuffer {
	if limit <= 0 {
		limit = DefaultMaxExecOutBytes
	}
	return &ExecCaptureBuffer{
		limit:   limit,
		tailCap: ExecFoldPreviewHalfBytes + utf8.UTFMax,
	}
}

func (b *ExecCaptureBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.totalBytes += uint64(len(p))
	b.newlines += uint64(bytes.Count(p, []byte{'\n'}))
	b.lastByte = p[len(p)-1]
	b.hasBytes = true
	b.appendTailLocked(p)
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *ExecCaptureBuffer) appendTailLocked(p []byte) {
	if b.tailCap <= 0 {
		return
	}
	if len(p) >= b.tailCap {
		b.tail = append(b.tail[:0], p[len(p)-b.tailCap:]...)
		return
	}
	overflow := len(b.tail) + len(p) - b.tailCap
	if overflow > 0 {
		copy(b.tail, b.tail[overflow:])
		b.tail = b.tail[:len(b.tail)-overflow]
	}
	b.tail = append(b.tail, p...)
}

func (b *ExecCaptureBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

func (b *ExecCaptureBuffer) TailBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.tail)
}

func (b *ExecCaptureBuffer) TotalBytes() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalBytes
}

func (b *ExecCaptureBuffer) TotalLines() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.hasBytes {
		return 0
	}
	if b.lastByte == '\n' {
		return b.newlines
	}
	return b.newlines + 1
}

func (b *ExecCaptureBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

type captureSnapshot struct {
	head       []byte
	tail       []byte
	totalBytes uint64
	totalLines uint64
	truncated  bool
}

func (b *ExecCaptureBuffer) snapshot() captureSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	lines := b.newlines
	if b.hasBytes && b.lastByte != '\n' {
		lines++
	}
	return captureSnapshot{
		head:       bytes.Clone(b.buf.Bytes()),
		tail:       bytes.Clone(b.tail),
		totalBytes: b.totalBytes,
		totalLines: lines,
		truncated:  b.truncated,
	}
}

type decodedFoldStream struct {
	head     []byte
	tail     []byte
	rawTotal uint64
	complete bool
	encoding string
	lossy    bool
}

func decodeRawStream(raw []byte) decodedFoldStream {
	if len(raw) == 0 {
		return decodedFoldStream{complete: true}
	}
	dec := wirecodec.DecodeWireText(raw)
	b := []byte(dec.Text)
	return decodedFoldStream{
		head: b, tail: b, rawTotal: uint64(len(raw)),
		complete: true, encoding: dec.Encoding, lossy: dec.Lossy,
	}
}

func decodeCaptureSnapshot(s captureSnapshot) decodedFoldStream {
	if s.totalBytes == 0 {
		return decodedFoldStream{complete: true}
	}
	// 须先对完整原始字节执行 DecodeWireText 再折叠，防止在 GBK/GB18030 多字节中段切片导致乱码或击穿 json/v2 编码。
	if !s.truncated && uint64(len(s.head)) == s.totalBytes {
		dec := wirecodec.DecodeWireText(s.head)
		b := []byte(dec.Text)
		return decodedFoldStream{
			head: b, tail: b, rawTotal: s.totalBytes,
			complete: true, encoding: dec.Encoding, lossy: dec.Lossy,
		}
	}
	headDec := wirecodec.DecodeWirePrefix(s.head)
	tailDec := wirecodec.DecodeWireSuffix(s.tail)
	enc := headDec.Encoding
	if enc == "" {
		enc = tailDec.Encoding
	}
	return decodedFoldStream{
		head:     []byte(headDec.Text),
		tail:     []byte(tailDec.Text),
		rawTotal: s.totalBytes,
		complete: false,
		encoding: enc,
		lossy:    headDec.Lossy || tailDec.Lossy,
	}
}

func FoldPreviewPair(stdout, stderr []byte, maxInlineBytes uint64) (string, string) {
	return foldDecodedPair(decodeRawStream(stdout), decodeRawStream(stderr), maxInlineBytes)
}

func FoldCapturePair(stdout, stderr *ExecCaptureBuffer, maxInlineBytes uint64) (string, string) {
	return foldDecodedPair(decodeCaptureSnapshot(stdout.snapshot()), decodeCaptureSnapshot(stderr.snapshot()), maxInlineBytes)
}

func foldDecodedPair(outS, errS decodedFoldStream, maxInlineBytes uint64) (string, string) {
	maxInline := int(min(maxInlineBytes, uint64(math.MaxInt)))
	outBudget, errBudget := allocateFoldBudgets(outS, errS, maxInline)
	return foldSingleStream(outS, outBudget), foldSingleStream(errS, errBudget)
}

func allocateFoldBudgets(outS, errS decodedFoldStream, maxInline int) (int, int) {
	minFold := len(foldSeparator) + 2
	hasOut, hasErr := outS.rawTotal > 0, errS.rawTotal > 0
	if !hasOut && !hasErr {
		return 0, 0
	}
	if !hasErr {
		return max(maxInline, minFold), 0
	}
	if !hasOut {
		return 0, max(maxInline, minFold)
	}
	maxInline = max(maxInline, 2*minFold)
	half := maxInline / 2
	if outS.complete && len(outS.head) <= half {
		return len(outS.head), maxInline - len(outS.head)
	}
	if errS.complete && len(errS.head) <= half {
		return maxInline - len(errS.head), len(errS.head)
	}
	return half, maxInline - half
}

func foldSingleStream(s decodedFoldStream, budget int) string {
	if s.rawTotal == 0 || budget <= 0 {
		return ""
	}
	if s.complete && uint64(len(s.head)) <= uint64(budget) {
		return string(s.head)
	}
	half := min(ExecFoldPreviewHalfBytes, (budget-len(foldSeparator))/2)
	if half < 1 {
		half = 1
	}
	head := trimUTF8Prefix(s.head, half)
	tail := trimUTF8Suffix(s.tail, half)
	return string(head) + foldSeparator + string(tail)
}

func trimUTF8Prefix(b []byte, maxLen int) []byte {
	if len(b) <= maxLen {
		return b
	}
	n := maxLen
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return b[:n]
}

func trimUTF8Suffix(b []byte, maxLen int) []byte {
	if len(b) <= maxLen {
		return b
	}
	start := len(b) - maxLen
	for start < len(b) && !utf8.RuneStart(b[start]) {
		start++
	}
	return b[start:]
}

func BuildLocalArtifactPayload(stdout, stderr []byte, maxBytes int) []byte {
	if maxBytes <= 0 {
		maxBytes = MaxLocalArtifactBytes
	}
	out, saturated := appendArtifactChunk(nil, stdout, maxBytes)
	if saturated || len(stderr) == 0 {
		return out
	}
	sep := []byte("--- stderr ---\n")
	if len(stdout) > 0 && stdout[len(stdout)-1] != '\n' {
		sep = []byte("\n--- stderr ---\n")
	}
	remForErr := maxBytes - len(out) - len(sep)
	if remForErr <= 0 {
		return out
	}
	errSlice, _ := appendArtifactChunk(nil, stderr, remForErr)
	if len(errSlice) == 0 {
		return out
	}
	out = append(out, sep...)
	return append(out, errSlice...)
}

func appendArtifactChunk(out, p []byte, maxBytes int) ([]byte, bool) {
	if len(p) == 0 {
		return out, false
	}
	rem := maxBytes - len(out)
	if rem <= 0 {
		return out, true
	}
	if len(p) > rem {
		if utf8.Valid(p) {
			return append(out, trimUTF8Prefix(p, rem)...), true
		}
		return append(out, p[:rem]...), true
	}
	return append(out, p...), false
}

type ExecFoldResultInput struct {
	NodeID         string
	Outcome        execution.ExecutionOutcome
	Stdout         string
	Stderr         string
	StdoutEncoding string
	StderrEncoding string
	StdoutLossy    bool
	StderrLossy    bool
	Truncated      bool
	Folded         bool
	TotalBytes     uint64
	TotalLines     uint64
	SpillMode      string
	ArtifactID     string
	ArtifactPath   string
	SpillError     string
}

func EncodeExecFoldedResult(in ExecFoldResultInput) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		NodeID         string      `json:"node_id"`
		Outcome        OutcomeJSON `json:"outcome"`
		Stdout         string      `json:"stdout"`
		Stderr         string      `json:"stderr"`
		StdoutEncoding string      `json:"stdout_encoding,omitzero"`
		StderrEncoding string      `json:"stderr_encoding,omitzero"`
		StdoutLossy    bool        `json:"stdout_lossy,omitzero"`
		StderrLossy    bool        `json:"stderr_lossy,omitzero"`
		Truncated      bool        `json:"truncated"`
		Folded         bool        `json:"folded,omitzero"`
		TotalBytes     uint64      `json:"total_bytes,omitzero"`
		TotalLines     uint64      `json:"total_lines,omitzero"`
		SpillMode      string      `json:"spill_mode,omitzero"`
		ArtifactID     string      `json:"artifact_id,omitzero"`
		ArtifactPath   string      `json:"artifact_path,omitzero"`
		SpillError     string      `json:"spill_error,omitzero"`
	}{
		NodeID:         in.NodeID,
		Outcome:        OutcomeJSON{Outcome: in.Outcome},
		Stdout:         in.Stdout,
		Stderr:         in.Stderr,
		StdoutEncoding: in.StdoutEncoding,
		StderrEncoding: in.StderrEncoding,
		StdoutLossy:    in.StdoutLossy,
		StderrLossy:    in.StderrLossy,
		Truncated:      in.Truncated,
		Folded:         in.Folded,
		TotalBytes:     in.TotalBytes,
		TotalLines:     in.TotalLines,
		SpillMode:      in.SpillMode,
		ArtifactID:     in.ArtifactID,
		ArtifactPath:   in.ArtifactPath,
		SpillError:     in.SpillError,
	})
}
