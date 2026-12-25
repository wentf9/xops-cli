package sesspriv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultRemoteSpillInlineBytes uint64 = 16 * 1024
	maxRemoteSpillBytes           uint64 = 10 << 20
	remoteSpillIDDomainTag               = "xops-mcp-remote-spill.v1"
	RemoteSpillLexicalPlaceholder        = "~/.cache/xops-mcp"
)

type ResolvedSpillPlan struct {
	Enabled        bool
	MaxInlineBytes uint64
	MaxSpillBytes  uint64
	ArtifactID     string
}

func ResolveRemoteSpillPlan(spill sessapi.RemoteSpillSpec, planDig plan.PlanDigest, cmdDig security.Digest, nodeID string) (ResolvedSpillPlan, error) {
	if !spill.Enabled {
		return ResolvedSpillPlan{}, nil
	}
	maxInline := spill.MaxInlineBytes
	if maxInline == 0 {
		maxInline = defaultRemoteSpillInlineBytes
	}
	maxSpill := spill.MaxSpillBytes
	if maxSpill == 0 {
		maxSpill = maxRemoteSpillBytes
	}
	if maxSpill > maxRemoteSpillBytes {
		return ResolvedSpillPlan{}, domi18n.EF(
			sessplan.ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "MaxSpillBytes"),
			domi18n.Uint64("value", maxSpill),
			domi18n.Int("min", 1),
			domi18n.Uint64("max", maxRemoteSpillBytes),
		)
	}
	artID, err := resolveSpillArtifactID(spill.ArtifactID, planDig, cmdDig, nodeID)
	if err != nil {
		return ResolvedSpillPlan{}, err
	}
	return ResolvedSpillPlan{Enabled: true, MaxInlineBytes: maxInline, MaxSpillBytes: maxSpill, ArtifactID: artID}, nil
}

func resolveSpillArtifactID(explicit string, planDig plan.PlanDigest, cmdDig security.Digest, nodeID string) (string, error) {
	if explicit != "" {
		if !isSafeArtifactID(explicit) {
			return "", domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ArtifactID"))
		}
		return explicit, nil
	}
	sum := sha256.Sum256([]byte(remoteSpillIDDomainTag + "\x00" + planDig.String() + "\x00" + cmdDig.String() + "\x00" + nodeID))
	return hex.EncodeToString(sum[:8]), nil
}

func isSafeArtifactID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func validateSpillArtifactID(enabled bool, id string) error {
	if enabled && !isSafeArtifactID(id) {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ArtifactID"))
	}
	return nil
}

type SpillCaptureBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	total    uint64
	maxBytes uint64
}

func NewSpillCaptureBuffer(maxBytes uint64) *SpillCaptureBuffer {
	return &SpillCaptureBuffer{maxBytes: maxBytes}
}

func (b *SpillCaptureBuffer) record(p []byte) {
	if len(p) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += uint64(len(p))
	if uint64(b.buf.Len()) < b.maxBytes {
		rem := b.maxBytes - uint64(b.buf.Len())
		if uint64(len(p)) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
}

func (b *SpillCaptureBuffer) Snapshot() ([]byte, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes()), b.total
}

func NewSpillTeeWriter(dst io.Writer, capBuf *SpillCaptureBuffer) io.Writer {
	return &spillTeeWriter{dst: dst, cap: capBuf}
}

type spillTeeWriter struct {
	dst io.Writer
	cap *SpillCaptureBuffer
}

func (w *spillTeeWriter) Write(p []byte) (int, error) {
	w.cap.record(p)
	if w.dst != nil {
		return w.dst.Write(p)
	}
	return len(p), nil
}

type RemoteFSOpener interface {
	OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error)
}

func resolveRemoteSpillDir(ctx context.Context, rfs ports.RemoteFSPort) (remotecanon.RemoteNamespace, pathalg.RemotePath, error) {
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, sessplan.ErrInvalidRequest)
	if err != nil {
		return algebraic.Zero[remotecanon.RemoteNamespace](), algebraic.Zero[pathalg.RemotePath](), err
	}
	dir, err := joinSpillDir(ns.CWD())
	return ns, dir, err
}

func PerformPostExecRemoteSpill(
	ctx context.Context,
	//xops:borrowed
	opener RemoteFSOpener,
	binding security.OperationBinding,
	strictVerify bool,
	spillPlan ResolvedSpillPlan,
	capBuf *SpillCaptureBuffer,
) sessapi.RemoteSpillResult {
	var res sessapi.RemoteSpillResult
	if !spillPlan.Enabled || capBuf == nil {
		return res
	}
	data, total := capBuf.Snapshot()
	if !shouldTriggerRemoteSpill(data, total, spillPlan.MaxInlineBytes) {
		return res
	}
	res.ArtifactID = spillPlan.ArtifactID
	if total > spillPlan.MaxSpillBytes {
		res.SpillError = domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCSessSpillSizeLimit, domi18n.Uint64("size", total), domi18n.Uint64("limit", spillPlan.MaxSpillBytes))
		return res
	}
	rfs, err := opener.OpenRemoteFS(ctx)
	if err != nil {
		res.SpillError = err
		return res
	}
	defer func() { _ = rfs.Close() }()
	spillPath, err := writeRemoteSpillFile(ctx, rfs, binding, strictVerify, spillPlan.ArtifactID, data)
	if err != nil {
		res.SpillError = err
		return res
	}
	res.SpillPath = algebraic.Some(spillPath)
	res.Spilled = true
	res.SpillBytes = uint64(len(data))
	return res
}

// Valid complete UTF-8 spills only when total > maxInline; non-UTF-8 uses upper bound total + 2*(nonASCII + unbuffered)
// to cover worst-case 3x GB18030 / ToValidUTF8 expansion so downstream folding never drops middle output.
func shouldTriggerRemoteSpill(data []byte, total, maxInline uint64) bool {
	if total > maxInline {
		return true
	}
	if uint64(len(data)) == total && utf8.Valid(data) {
		return false
	}
	var nonASCII uint64
	for _, b := range data {
		if b >= utf8.RuneSelf {
			nonASCII++
		}
	}
	if total > uint64(len(data)) {
		nonASCII += total - uint64(len(data))
	}
	if nonASCII > (math.MaxUint64-total)/2 {
		return true
	}
	return total+2*nonASCII > maxInline
}

func writeRemoteSpillFile(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	binding security.OperationBinding,
	strictVerify bool,
	artifactID string,
	data []byte,
) (pathalg.RemotePath, error) {
	ns, spillDir, err := resolveRemoteSpillDir(ctx, rfs)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	filePath, err := joinSpillFile(spillDir, artifactID)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if strictVerify && (!remotecanon.MatchesAuthorizedBinding(ns, spillDir, binding) || !remotecanon.MatchesAuthorizedBinding(ns, filePath, binding)) {
		return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCSessSpillHomeDrift)
	}
	cacheDir := spillDir.Dir()
	if err := verifyAndCreateSpillDirs(ctx, rfs, cacheDir, spillDir); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	writeSpec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if _, err := rfs.WriteFileAtomic(ctx, filePath, writeSpec, bytes.NewReader(data)); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return filePath, nil
}

func verifyAndCreateSpillDirs(ctx context.Context, rfs ports.RemoteFSPort, cacheDir, spillDir pathalg.RemotePath) error {
	if err := ensureSpillDirNotSymlink(ctx, rfs, cacheDir); err != nil {
		return err
	}
	if err := ensureSpillDirNotSymlink(ctx, rfs, spillDir); err != nil {
		return err
	}
	if err := rfs.MkdirAll(ctx, spillDir, 0o700); err != nil {
		return err
	}
	if err := ensureSpillDirNotSymlink(ctx, rfs, cacheDir); err != nil {
		return err
	}
	return ensureSpillDirNotSymlink(ctx, rfs, spillDir)
}

func ensureSpillDirNotSymlink(ctx context.Context, rfs ports.RemoteFSPort, dir pathalg.RemotePath) error {
	st, err := rfs.Lstat(ctx, dir)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsSymlink() || !st.IsDir() {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyUCSessSpillSymlinkRejected, domi18n.BoundStr("path", dir.String()))
	}
	return nil
}

func rebuildBindingWithPaths(b security.OperationBinding, canPaths, recPaths []string) (security.OperationBinding, error) {
	return security.NewOperationBinding(security.OperationBindingSpec{
		Capability: b.Capability(), Tool: b.Tool(), Action: b.Action(),
		NodeID: b.NodeID(), NodeIDs: b.NodeIDs(), Endpoint: b.Endpoint(),
		CanonicalPaths: canPaths, RecursivePaths: recPaths,
		CommandDigest: b.CommandDigest(), PlanDigest: b.PlanDigest(), Parameters: b.Parameters(),
	})
}

func stripString(in []string, drop string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

func mergeSortedUniqueStrings(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	slices.Sort(out)
	return slices.Compact(out)
}
