package toolutil

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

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

func NextLocalArtifactID(nodeID string, seq, totalBytes uint64) string {
	raw := "xops-local-artifact.v1\x00" + nodeID + "\x00" + strconv.FormatUint(seq, 10) + "\x00" + strconv.FormatUint(totalBytes, 10)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

func WriteLocalExecArtifact(
	scopedFS ports.ScopedRootFS,
	artRoot pathalg.LocalDir,
	artifactID string,
	payload []byte,
) (string, error) {
	fileName := "exec-" + artifactID + ".log"
	dest, err := pathalg.ParseLocalRootedDest(fileName)
	if err != nil {
		return "", fmt.Errorf("failed to write local exec artifact %s: %w", artifactID, err)
	}
	if err := scopedFS.EnsureRoot(artRoot, 0o700); err != nil {
		return "", fmt.Errorf("failed to write local exec artifact %s: %w", artifactID, err)
	}
	if err := scopedFS.WithRoot(artRoot, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(payload)
			return wErr
		})
	}); err != nil {
		return "", fmt.Errorf("failed to write local exec artifact %s: %w", artifactID, err)
	}
	return dest.String(), nil
}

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

func FinalizeLocalOrTruncateResult(in LocalSpillFinalizeInput) (protocol.CallToolResult, error) {
	outSnap, errSnap := in.Stdout.snapshot(), in.Stderr.snapshot()
	outDec, errDec := decodeCaptureSnapshot(outSnap), decodeCaptureSnapshot(errSnap)
	totalBytes := outSnap.totalBytes + errSnap.totalBytes
	totalLines := outSnap.totalLines + errSnap.totalLines
	decodedBytes := uint64(len(outDec.head)) + uint64(len(errDec.head))
	if !in.FoldEnabled || (totalBytes <= in.MaxInline && decodedBytes <= in.MaxInline) {
		return EncodeExecFoldedResult(ExecFoldResultInput{
			NodeID:         in.NodeID,
			Outcome:        in.Outcome,
			Stdout:         string(outDec.head),
			Stderr:         string(errDec.head),
			StdoutEncoding: outDec.encoding,
			StderrEncoding: errDec.encoding,
			StdoutLossy:    outDec.lossy,
			StderrLossy:    errDec.lossy,
			Truncated:      outSnap.truncated || errSnap.truncated,
		})
	}
	outPrev, errPrev := foldDecodedPair(outDec, errDec, in.MaxInline)
	resIn := ExecFoldResultInput{
		NodeID:         in.NodeID,
		Outcome:        in.Outcome,
		Stdout:         outPrev,
		Stderr:         errPrev,
		StdoutEncoding: outDec.encoding,
		StderrEncoding: errDec.encoding,
		StdoutLossy:    outDec.lossy,
		StderrLossy:    errDec.lossy,
		Truncated:      true,
		Folded:         true,
		TotalBytes:     totalBytes,
		TotalLines:     totalLines,
		SpillMode:      in.EffMode,
	}
	if in.EffMode == SpillModeLocalArtifact {
		if artRoot, ok := in.ArtRoot.Get(); ok {
			artID := NextLocalArtifactID(in.NodeID, in.NextSeq(), totalBytes)
			// 落盘已解码修复边界的 UTF-8 流，避免 stdout/stderr 混编或中段截断损坏产物文件。
			payload := BuildLocalArtifactPayload(outDec.head, errDec.head, MaxLocalArtifactBytes)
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

func FinalizeRemoteSpillResult(
	nodeID string,
	res ucsess.ExecSpillResult,
	stdout, stderr *ExecCaptureBuffer,
	maxInline uint64,
) (protocol.CallToolResult, error) {
	outSnap, errSnap := stdout.snapshot(), stderr.snapshot()
	outDec, errDec := decodeCaptureSnapshot(outSnap), decodeCaptureSnapshot(errSnap)
	totalBytes := outSnap.totalBytes + errSnap.totalBytes
	totalLines := outSnap.totalLines + errSnap.totalLines
	decodedBytes := uint64(len(outDec.head)) + uint64(len(errDec.head))
	folded := totalBytes > maxInline || decodedBytes > maxInline
	outStr, errStr := string(outDec.head), string(errDec.head)
	if folded {
		outStr, errStr = foldDecodedPair(outDec, errDec, maxInline)
	}
	resIn := ExecFoldResultInput{
		NodeID:         nodeID,
		Outcome:        res.Outcome,
		Stdout:         outStr,
		Stderr:         errStr,
		StdoutEncoding: outDec.encoding,
		StderrEncoding: errDec.encoding,
		StdoutLossy:    outDec.lossy,
		StderrLossy:    errDec.lossy,
		Truncated:      folded || outSnap.truncated || errSnap.truncated,
		Folded:         folded,
	}
	if res.Spill.Spilled || res.Spill.SpillError != nil {
		resIn.ArtifactID = res.Spill.ArtifactID
		resIn.TotalBytes = totalBytes
		resIn.TotalLines = totalLines
		resIn.SpillMode = SpillModeRemoteCache
	} else if folded {
		resIn.TotalBytes = totalBytes
		resIn.TotalLines = totalLines
		resIn.SpillMode = SpillModeTruncateOnly
	}
	if sp, ok := res.Spill.SpillPath.Get(); ok {
		resIn.ArtifactPath = sp.String()
	}
	if res.Spill.SpillError != nil {
		resIn.SpillError = security.SanitizePromptText(res.Spill.SpillError.Error())
	}
	return EncodeExecFoldedResult(resIn)
}
