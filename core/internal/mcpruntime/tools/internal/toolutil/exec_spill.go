package toolutil

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResolveExecCaptureLimit 按 spill_mode 与可选显式 max_output_bytes 计算本地 stdout/stderr 捕获上限。
func ResolveExecCaptureLimit(rawMaxOutput uint64, effectiveMode string, foldEnabled bool) int {
	if !foldEnabled {
		return ClampOutputLimit(rawMaxOutput)
	}
	if rawMaxOutput > 0 {
		if effectiveMode == SpillModeLocalArtifact {
			if rawMaxOutput > uint64(MaxLocalArtifactBytes) {
				return MaxLocalArtifactBytes
			}
			return int(rawMaxOutput)
		}
		return ClampOutputLimit(rawMaxOutput)
	}
	if effectiveMode == SpillModeLocalArtifact {
		return MaxLocalArtifactBytes
	}
	return DefaultMaxExecOutBytes
}

// EffectiveLocalSpillMode 在请求 local_artifact 但 artifactRoot 或 scopedFS 缺席时优雅降级为 truncate_only。
func EffectiveLocalSpillMode(
	reqMode string,
	scopedFS ports.ScopedRootFS,
	artifactRoot algebraic.Option[pathalg.LocalDir],
) (string, algebraic.Option[pathalg.LocalDir]) {
	if reqMode != SpillModeLocalArtifact {
		return reqMode, algebraic.None[pathalg.LocalDir]()
	}
	artRoot, ok := artifactRoot.Get()
	if !ok || !artRoot.IsValid() || scopedFS == nil {
		return SpillModeTruncateOnly, algebraic.None[pathalg.LocalDir]()
	}
	return SpillModeLocalArtifact, algebraic.Some(artRoot)
}

// NextLocalArtifactID 生成 16 位十六进制确定性本地产物 ID（零全局随机状态）。
func NextLocalArtifactID(nodeID string, seq, totalBytes uint64) string {
	raw := "xops-local-artifact.v1\x00" + nodeID + "\x00" + strconv.FormatUint(seq, 10) + "\x00" + strconv.FormatUint(totalBytes, 10)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

// WriteLocalExecArtifact 经 ScopedRootFS.WithRoot(artifactRoot) 以 0600 权限原子落盘 exec-<id>.log。
func WriteLocalExecArtifact(
	scopedFS ports.ScopedRootFS,
	artRoot pathalg.LocalDir,
	artifactID string,
	payload []byte,
) (string, error) {
	fileName := "exec-" + artifactID + ".log"
	dest, err := pathalg.ParseLocalRootedDest(fileName)
	if err != nil {
		return "", domi18n.Wrap(err, domi18n.KeyMCPExecSpillWriteFailed, domi18n.BoundStr("artifact_id", artifactID))
	}
	if err := scopedFS.EnsureRoot(artRoot, 0o700); err != nil {
		return "", domi18n.Wrap(err, domi18n.KeyMCPExecSpillWriteFailed, domi18n.BoundStr("artifact_id", artifactID))
	}
	if err := scopedFS.WithRoot(artRoot, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(payload)
			return wErr
		})
	}); err != nil {
		return "", domi18n.Wrap(err, domi18n.KeyMCPExecSpillWriteFailed, domi18n.BoundStr("artifact_id", artifactID))
	}
	return dest.String(), nil
}

// LocalSpillFinalizeInput 封装本地折叠与可选落盘结果编码所需输入。
type LocalSpillFinalizeInput struct {
	NodeID      string
	Outcome     execution.ExecutionOutcome
	Stdout      *ExecCaptureBuffer
	Stderr      *ExecCaptureBuffer
	MaxInline   uint64
	FoldEnabled bool
	EffMode     string
	ArtRoot     algebraic.Option[pathalg.LocalDir]
	ScopedFS    ports.ScopedRootFS
	NextSeq     func() uint64
}

// FinalizeLocalOrTruncateResult 编码 local_artifact 或 truncate_only 模式的 terminal_exec 结果。
func FinalizeLocalOrTruncateResult(in LocalSpillFinalizeInput) (protocol.CallToolResult, error) {
	outBytes, errBytes := in.Stdout.Bytes(), in.Stderr.Bytes()
	totalBytes := in.Stdout.TotalBytes() + in.Stderr.TotalBytes()
	totalLines := in.Stdout.TotalLines() + in.Stderr.TotalLines()
	if !in.FoldEnabled || totalBytes <= in.MaxInline {
		return EncodeExecFoldedResult(ExecFoldResultInput{
			NodeID:    in.NodeID,
			Outcome:   in.Outcome,
			Stdout:    string(outBytes),
			Stderr:    string(errBytes),
			Truncated: in.Stdout.Truncated() || in.Stderr.Truncated(),
		})
	}
	outPrev, errPrev := FoldCapturePair(in.Stdout, in.Stderr, in.MaxInline)
	resIn := ExecFoldResultInput{
		NodeID:     in.NodeID,
		Outcome:    in.Outcome,
		Stdout:     outPrev,
		Stderr:     errPrev,
		Truncated:  true,
		Folded:     true,
		TotalBytes: totalBytes,
		TotalLines: totalLines,
		SpillMode:  in.EffMode,
	}
	if in.EffMode == SpillModeLocalArtifact {
		if artRoot, ok := in.ArtRoot.Get(); ok {
			artID := NextLocalArtifactID(in.NodeID, in.NextSeq(), totalBytes)
			payload := BuildLocalArtifactPayload(outBytes, errBytes, MaxLocalArtifactBytes)
			artPath, wErr := WriteLocalExecArtifact(in.ScopedFS, artRoot, artID, payload)
			resIn.ArtifactID = artID
			if wErr != nil {
				resIn.SpillError = security.SanitizePromptText(wErr.Error())
			} else {
				resIn.ArtifactPath = artPath
			}
		}
	}
	return EncodeExecFoldedResult(resIn)
}

// FinalizeRemoteSpillResult 编码 remote_cache 模式的 ExecWithSpill / ExecPrivilegedWithSpill 结果，
// 将非致命 SpillError 映射为 spill_error 并保留原始 ExecutionOutcome 与折叠预览。
func FinalizeRemoteSpillResult(
	nodeID string,
	res ucsess.ExecSpillResult,
	stdout, stderr *ExecCaptureBuffer,
	maxInline uint64,
) (protocol.CallToolResult, error) {
	outBytes, errBytes := stdout.Bytes(), stderr.Bytes()
	totalBytes := stdout.TotalBytes() + stderr.TotalBytes()
	totalLines := stdout.TotalLines() + stderr.TotalLines()
	folded := totalBytes > maxInline || res.Spill.Spilled
	outStr, errStr := string(outBytes), string(errBytes)
	if folded {
		outStr, errStr = FoldCapturePair(stdout, stderr, maxInline)
	}
	artID := ""
	if res.Spill.Spilled || res.Spill.SpillError != nil {
		artID = res.Spill.ArtifactID
	}
	resIn := ExecFoldResultInput{
		NodeID:     nodeID,
		Outcome:    res.Outcome,
		Stdout:     outStr,
		Stderr:     errStr,
		Truncated:  folded || stdout.Truncated() || stderr.Truncated(),
		Folded:     folded,
		ArtifactID: artID,
	}
	if folded || res.Spill.SpillError != nil {
		resIn.TotalBytes = totalBytes
		resIn.TotalLines = totalLines
		resIn.SpillMode = SpillModeRemoteCache
	}
	if sp, ok := res.Spill.SpillPath.Get(); ok {
		resIn.ArtifactPath = sp.String()
	}
	if res.Spill.SpillError != nil {
		resIn.SpillError = security.SanitizePromptText(res.Spill.SpillError.Error())
	}
	return EncodeExecFoldedResult(resIn)
}
