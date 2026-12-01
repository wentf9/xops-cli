package toolutil

import (
	"bytes"
	"sync"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

// MCP terminal_exec 输出折叠与双轨落盘阈值常量（ADR-020）。
const (
	DefaultExecMaxInlineBytes uint64 = 16 * 1024  // 默认内联上限 16 KiB
	MinExecMaxInlineBytes     uint64 = 1024       // 最小内联上限 1 KiB
	MaxExecMaxInlineBytes     uint64 = 256 * 1024 // 最大内联上限 256 KiB
	MaxLocalArtifactBytes     int    = 16 << 20   // local_artifact 本地制品文件硬上限 16 MiB
	ExecFoldPreviewHalfBytes  int    = 4096       // 折叠头尾预览每侧上限 4 KiB

	SpillModeLocalArtifact = "local_artifact"
	SpillModeRemoteCache   = "remote_cache"
	SpillModeTruncateOnly  = "truncate_only"

	foldSeparator = "\n... [output folded] ...\n"
)

// ParseExecFoldOptions 校验并归一化 terminal_exec 的 max_inline_bytes 与 spill_mode 参数。
func ParseExecFoldOptions(maxInlineOpt algebraic.Option[uint64], rawMode string) (uint64, string, error) {
	maxInline := DefaultExecMaxInlineBytes
	if v, ok := maxInlineOpt.Get(); ok {
		if v < MinExecMaxInlineBytes || v > MaxExecMaxInlineBytes {
			return 0, "", domi18n.EF(
				protocol.ErrInvalidParams, domi18n.KeyCommonFieldRange,
				domi18n.Str("field", "max_inline_bytes"),
				domi18n.Uint64("value", v),
				domi18n.Uint64("min", MinExecMaxInlineBytes),
				domi18n.Uint64("max", MaxExecMaxInlineBytes),
			)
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
		return 0, "", domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "spill_mode"))
	}
}

// ExecCaptureBuffer 并发安全地采集命令输出，同时精确累计真实总字节数、总行数与真实尾部滑动窗口（供超出内存上限时仍保留真尾预览）。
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

// NewExecCaptureBuffer 构造带硬上限与真尾滑动窗口的命令输出采集缓冲。
func NewExecCaptureBuffer(limit int) *ExecCaptureBuffer {
	if limit <= 0 {
		limit = DefaultMaxExecOutBytes
	}
	return &ExecCaptureBuffer{
		limit:   limit,
		tailCap: ExecFoldPreviewHalfBytes + utf8.UTFMax,
	}
}

// Write 写入输出分片，统计真实总字节与换行数并维护真尾窗口，超出内存上限时仅截断主缓存并置位 truncated。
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

// Bytes 返回已缓存字节的副本。
func (b *ExecCaptureBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// TailBytes 返回全流真实末尾滑动窗口的副本（即使总输出超过主缓冲 limit 仍保留真正尾部字节）。
func (b *ExecCaptureBuffer) TailBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.tail)
}

// TotalBytes 返回写入本流的真实累计字节数（含被缓冲截断部分）。
func (b *ExecCaptureBuffer) TotalBytes() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalBytes
}

// TotalLines 返回写入本流的逻辑行数（末行无换行符亦计 1 行，空流返回 0）。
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

// Truncated 报告缓冲是否超过内存硬上限发生截断。
func (b *ExecCaptureBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// FoldPreviewPair 按联合上限 maxInlineBytes 对 stdout/stderr 执行头尾（每侧默认上限 4 KiB）UTF-8 安全预览折叠，
// 保证合并内联输出严格 <= maxInlineBytes 且被折叠流恒携带 [output folded] 标记。
func FoldPreviewPair(stdout, stderr []byte, maxInlineBytes uint64) (string, string) {
	return foldStreamPair(stdout, stdout, uint64(len(stdout)), stderr, stderr, uint64(len(stderr)), maxInlineBytes)
}

// FoldCapturePair 使用采集缓冲的前缀与真尾滑动窗口执行 UTF-8 安全预览折叠，即使输出超过内存捕获上限仍保留真实尾部。
func FoldCapturePair(stdout, stderr *ExecCaptureBuffer, maxInlineBytes uint64) (string, string) {
	return foldStreamPair(
		stdout.Bytes(), stdout.TailBytes(), stdout.TotalBytes(),
		stderr.Bytes(), stderr.TailBytes(), stderr.TotalBytes(),
		maxInlineBytes,
	)
}

func foldStreamPair(
	outHead, outTail []byte, outTotal uint64,
	errHead, errTail []byte, errTotal uint64,
	maxInlineBytes uint64,
) (string, string) {
	outBudget, errBudget := allocateFoldBudgets(outTotal, errTotal, int(maxInlineBytes))
	return foldSingleStream(outHead, outTail, outTotal, outBudget), foldSingleStream(errHead, errTail, errTotal, errBudget)
}

func allocateFoldBudgets(outTotal, errTotal uint64, maxInline int) (int, int) {
	if maxInline < len(foldSeparator)+2 {
		maxInline = len(foldSeparator) + 2
	}
	if errTotal == 0 {
		return maxInline, 0
	}
	if outTotal == 0 {
		return 0, maxInline
	}
	half := maxInline / 2
	if outTotal <= uint64(half) {
		return int(outTotal), maxInline - int(outTotal)
	}
	if errTotal <= uint64(half) {
		return maxInline - int(errTotal), int(errTotal)
	}
	return half, maxInline - half
}

func foldSingleStream(headSrc, tailSrc []byte, total uint64, budget int) string {
	if total == 0 || budget <= 0 {
		return ""
	}
	if total <= uint64(budget) && uint64(len(headSrc)) == total {
		return string(headSrc)
	}
	half := min(ExecFoldPreviewHalfBytes, (budget-len(foldSeparator))/2)
	if half < 1 {
		half = 1
	}
	head := trimUTF8Prefix(headSrc, half)
	tail := trimUTF8Suffix(tailSrc, half)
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

// BuildLocalArtifactPayload 将 stdout 与 stderr 拼接为有界（<= maxBytes）本地制品日志载荷。
func BuildLocalArtifactPayload(stdout, stderr []byte, maxBytes int) []byte {
	if maxBytes <= 0 {
		maxBytes = MaxLocalArtifactBytes
	}
	var buf bytes.Buffer
	writeBounded := func(p []byte) {
		rem := maxBytes - buf.Len()
		if rem <= 0 || len(p) == 0 {
			return
		}
		if len(p) > rem {
			_, _ = buf.Write(p[:rem])
			return
		}
		_, _ = buf.Write(p)
	}
	writeBounded(stdout)
	if len(stderr) > 0 {
		if len(stdout) > 0 && stdout[len(stdout)-1] != '\n' {
			writeBounded([]byte("\n"))
		}
		writeBounded([]byte("--- stderr ---\n"))
		writeBounded(stderr)
	}
	return buf.Bytes()
}

// ExecFoldResultInput 封装折叠与双轨落盘响应编码所需的全部只读字段。
type ExecFoldResultInput struct {
	NodeID       string
	Outcome      execution.ExecutionOutcome
	Stdout       string
	Stderr       string
	Truncated    bool
	Folded       bool
	TotalBytes   uint64
	TotalLines   uint64
	SpillMode    string
	ArtifactID   string
	ArtifactPath string
	SpillError   string
}

// EncodeExecFoldedResult 将命令执行与可选折叠/落盘结果编码为向后兼容的规范 MCP CallToolResult。
func EncodeExecFoldedResult(in ExecFoldResultInput) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		NodeID       string      `json:"node_id"`
		Outcome      OutcomeJSON `json:"outcome"`
		Stdout       string      `json:"stdout"`
		Stderr       string      `json:"stderr"`
		Truncated    bool        `json:"truncated"`
		Folded       bool        `json:"folded,omitzero"`
		TotalBytes   uint64      `json:"total_bytes,omitzero"`
		TotalLines   uint64      `json:"total_lines,omitzero"`
		SpillMode    string      `json:"spill_mode,omitzero"`
		ArtifactID   string      `json:"artifact_id,omitzero"`
		ArtifactPath string      `json:"artifact_path,omitzero"`
		SpillError   string      `json:"spill_error,omitzero"`
	}{
		NodeID:       in.NodeID,
		Outcome:      OutcomeJSON{Outcome: in.Outcome},
		Stdout:       in.Stdout,
		Stderr:       in.Stderr,
		Truncated:    in.Truncated,
		Folded:       in.Folded,
		TotalBytes:   in.TotalBytes,
		TotalLines:   in.TotalLines,
		SpillMode:    in.SpillMode,
		ArtifactID:   in.ArtifactID,
		ArtifactPath: in.ArtifactPath,
		SpillError:   in.SpillError,
	})
}
