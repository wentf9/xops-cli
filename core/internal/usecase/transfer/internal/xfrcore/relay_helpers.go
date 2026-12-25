package xfrcore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MinRelayChunkBytes     int64 = 64 << 10
	DefaultRelayChunkBytes int64 = 128 << 10
	MaxRelayChunkBytes     int64 = 256 << 10
	relayPlansDigestTag          = "xops.transfer.relay.plans.v1"
	batchPlansDigestTag          = "xops.transfer.batch.plans.v1"
)

func ResolveRelayChunkSize(requested int64) (int64, error) {
	if requested == 0 {
		return DefaultRelayChunkBytes, nil
	}
	if requested < MinRelayChunkBytes || requested > MaxRelayChunkBytes {
		return 0, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "ChunkSize"),
			domi18n.Int64("value", requested),
			domi18n.Int64("min", MinRelayChunkBytes),
			domi18n.Int64("max", MaxRelayChunkBytes),
		)
	}
	return requested, nil
}

func PlansShareIntermediateHop(src, dst plan.SealedConnectionPlan) bool {
	if !src.IsValid() || !dst.IsValid() || src.PlanDigest().Equal(dst.PlanDigest()) {
		return false
	}
	srcDigests := make(map[string]struct{}, src.Len())
	for i := range src.Len() {
		if d, ok := src.HopDigestAt(i); ok && d.IsValid() {
			srcDigests[d.String()] = struct{}{}
		}
	}
	for i := range dst.Len() {
		if d, ok := dst.HopDigestAt(i); ok && d.IsValid() {
			if _, shared := srcDigests[d.String()]; shared {
				return true
			}
		}
	}
	return false
}

func DigestRelayPlans(src, dst plan.SealedConnectionPlan) security.Digest {
	h := sha256.New()
	writeHashLP(h, relayPlansDigestTag)
	writeHashLP(h, src.PlanDigest().String())
	writeHashLP(h, dst.PlanDigest().String())
	return DigestFromHash(h)
}

func DigestBatchPlans(nodeIDs []string, plans []plan.SealedConnectionPlan) security.Digest {
	h := sha256.New()
	writeHashLP(h, batchPlansDigestTag)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(len(nodeIDs)))
	_, _ = h.Write(b[:])
	for i := range nodeIDs {
		writeHashLP(h, nodeIDs[i])
		writeHashLP(h, plans[i].PlanDigest().String())
	}
	return DigestFromHash(h)
}

func writeHashLP(w io.Writer, s string) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(len(s)))
	_, _ = w.Write(b[:])
	_, _ = io.WriteString(w, s)
}

func IsSameRemoteAnchor(src, dst ports.RemoteFileStat) bool {
	return src.IsValid() && dst.IsValid() &&
		src.Anchor().HasDevIno() && dst.Anchor().HasDevIno() &&
		src.Anchor().Dev() == dst.Anchor().Dev() && src.Anchor().Ino() == dst.Anchor().Ino()
}

func IsSameRemotePathWithNS(ns remotecanon.RemoteNamespace, a, b pathalg.RemotePath) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	if !ns.IsWinSFTP() {
		return a.Equal(b)
	}
	return equalFoldASCII(canonicalWinOrRaw(a), canonicalWinOrRaw(b))
}

// POSIX compares bytes; Win32-OpenSSH uses ASCII case-folding to catch case-variant nesting like /C:/App -> /c:/app/sub.
func IsRemoteSubtreeOverlapWithNS(ns remotecanon.RemoteNamespace, srcCanon, dstCanon pathalg.RemotePath) bool {
	if !srcCanon.IsValid() || !dstCanon.IsValid() {
		return false
	}
	if !ns.IsWinSFTP() {
		s, d := srcCanon.String(), dstCanon.String()
		return s == "/" || d == s || strings.HasPrefix(d, s+"/")
	}
	s, d := canonicalWinOrRaw(srcCanon), canonicalWinOrRaw(dstCanon)
	if s == "/" {
		return true
	}
	return equalFoldASCII(d, s) || (len(d) > len(s) && d[len(s)] == '/' && equalFoldASCII(d[:len(s)], s))
}

func canonicalWinOrRaw(p pathalg.RemotePath) string {
	if w, ok := p.AsSFTPWindowsAbs(); ok {
		return w.String()
	}
	return p.String()
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if toUpperASCIIByte(ca) != toUpperASCIIByte(cb) {
			return false
		}
	}
	return true
}

func toUpperASCIIByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

type (
	PlannedRelayDir struct {
		Src, Dst pathalg.RemotePath
		Perm     fs.FileMode
		ModTime  time.Time
	}
	PlannedRelayFile struct {
		Src, Dst pathalg.RemotePath
		Size     int64
		Perm     fs.FileMode
		ModTime  time.Time
	}
	RelayTreePlan struct {
		MaxFiles   int
		MaxBytes   uint64
		TotalBytes uint64
		Dirs       []PlannedRelayDir
		Files      []PlannedRelayFile
	}
)

const maxRelayWalkDepth = 64

func WalkRemoteSourceTree(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	dstDir pathalg.RemotePath,
	preserveMode bool,
	pl *RelayTreePlan,
) error {
	visited := make(map[string]struct{})
	return walkRemoteSourceTreeDepth(ctx, srcRFS, srcDir, srcStat, dstDir, preserveMode, 0, visited, pl)
}

func walkRemoteSourceTreeDepth(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	dstDir pathalg.RemotePath,
	preserveMode bool,
	depth int,
	visited map[string]struct{},
	pl *RelayTreePlan,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxRelayWalkDepth {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "relay_depth"), domi18n.Int("count", depth), domi18n.Int("limit", maxRelayWalkDepth))
	}
	visitKey := remoteDirVisitKey(srcDir, srcStat)
	if _, seen := visited[visitKey]; seen {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", srcDir.String()))
	}
	visited[visitKey] = struct{}{}
	if maxDirs := max(pl.MaxFiles, 1); len(pl.Dirs)+1 > maxDirs {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "relay_dirs"), domi18n.Int("count", len(pl.Dirs)+1), domi18n.Int("limit", maxDirs))
	}
	dirPerm := DefaultDirPerm
	if preserveMode && srcStat.Perm() != 0 {
		dirPerm = srcStat.Perm()
	}
	pl.Dirs = append(pl.Dirs, PlannedRelayDir{Src: srcDir, Dst: dstDir, Perm: dirPerm, ModTime: srcStat.ModTime()})
	entries, err := srcRFS.ReadDir(ctx, srcDir)
	if err != nil {
		return err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	for _, ent := range sorted {
		if err := walkRemoteSourceEntry(ctx, srcRFS, srcDir, dstDir, ent, preserveMode, depth, visited, pl); err != nil {
			return err
		}
	}
	return nil
}

func remoteDirVisitKey(dir pathalg.RemotePath, st ports.RemoteFileStat) string {
	if st.Anchor().HasDevIno() {
		return strconv.FormatUint(st.Anchor().Dev(), 10) + ":" + strconv.FormatUint(st.Anchor().Ino(), 10)
	}
	return dir.String()
}

func walkRemoteSourceEntry(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir, dstDir pathalg.RemotePath,
	ent ports.RemoteDirEntry,
	preserveMode bool,
	depth int,
	visited map[string]struct{},
	pl *RelayTreePlan,
) error {
	childSrc, e1 := srcDir.Join(ent.Name())
	childDst, e2 := dstDir.Join(ent.Name())
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	lst, err := srcRFS.Lstat(ctx, childSrc)
	if err != nil {
		return err
	}
	switch {
	case lst.IsSymlink():
		return domi18n.WrapS(
			ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", childSrc.String()),
		)
	case lst.IsDir():
		return walkRemoteSourceTreeDepth(ctx, srcRFS, childSrc, lst, childDst, preserveMode, depth+1, visited, pl)
	case lst.IsRegular():
		if len(pl.Files)+1 > pl.MaxFiles {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "files"), domi18n.Int("count", len(pl.Files)+1), domi18n.Int("limit", pl.MaxFiles))
		}
		if uint64(lst.Size()) > pl.MaxBytes || pl.TotalBytes > pl.MaxBytes-uint64(lst.Size()) {
			return domi18n.EF(
				fsm.ErrTransferSizeExceeded,
				domi18n.KeyCommonSizeLimit,
				domi18n.Str("kind", "relay_bytes"),
				domi18n.Uint64("size", pl.TotalBytes+uint64(lst.Size())),
				domi18n.Uint64("limit", pl.MaxBytes),
			)
		}
		pl.TotalBytes += uint64(lst.Size())
		perm := fs.FileMode(0o644)
		if preserveMode && lst.Perm() != 0 {
			perm = lst.Perm()
		}
		pl.Files = append(pl.Files, PlannedRelayFile{Src: childSrc, Dst: childDst, Size: lst.Size(), Perm: perm, ModTime: lst.ModTime()})
		return nil
	default:
		return domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", childSrc.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
}

type RelayFileStreamParams struct {
	SrcPath, DstPath, StagePath pathalg.RemotePath
	Size                        int64
	ChunkSize                   int64
	Perm                        fs.FileMode
	ApplyPerm                   bool
	PreserveTimes               bool
	ModTime                     time.Time
	RenameSpec                  ports.RemoteRenameSpec
	ExpectedDigest              algebraic.Option[security.Digest]
	TransferID                  security.OperationID
	StartedAt                   time.Time
	DirProgress                 *DirProgress
	FilePath                    string
	WrapSrcErr                  func(error) error
	WrapDstErr                  func(error) error
}

func wrapRelayErr(fn func(error) error, err error) error {
	if err == nil || fn == nil {
		return err
	}
	return fn(err)
}

func StreamRemoteToRemoteFile(
	ctx context.Context,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *Emitter,
	p RelayFileStreamParams,
) (security.Digest, bool, error) {
	if p.ChunkSize <= 0 {
		return algebraic.Zero[security.Digest](), false, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "chunk_size"))
	}
	if p.Size < 0 || uint64(p.Size) > fsm.MaxTransferBytes {
		return algebraic.Zero[security.Digest](), false, domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "remote_file"),
			domi18n.Int64("size", p.Size),
			domi18n.Uint64("limit", fsm.MaxTransferBytes),
		)
	}
	committed := false
	defer func() {
		if !committed {
			_ = dstRFS.Remove(context.WithoutCancel(ctx), p.StagePath)
		}
	}()
	digest, err := pumpRemoteChunks(ctx, srcRFS, dstRFS, emitter, p)
	if err != nil {
		return algebraic.Zero[security.Digest](), false, err
	}
	if expDig, ok := p.ExpectedDigest.Get(); ok && !expDig.Equal(digest) {
		return algebraic.Zero[security.Digest](), false, domi18n.EF(
			ErrDigestMismatch,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "sha256"),
			domi18n.Str("expected", expDig.String()),
			domi18n.Str("actual", digest.String()),
		)
	}
	if p.Size > 0 {
		stageDig, hErr := remotecanon.HashRemoteStage(ctx, dstRFS, algebraic.Some(p.StagePath), uint64(p.Size), p.ChunkSize, ErrInvalidRequest)
		if hErr != nil {
			return algebraic.Zero[security.Digest](), false, wrapRelayErr(p.WrapDstErr, hErr)
		}
		if !stageDig.Equal(digest) {
			return algebraic.Zero[security.Digest](), false, domi18n.EF(
				ErrDigestMismatch,
				domi18n.KeyCommonMismatch,
				domi18n.Str("field", "sha256"),
				domi18n.Str("expected", digest.String()),
				domi18n.Str("actual", stageDig.String()),
			)
		}
	}
	preserved, err := commitRelayStage(ctx, dstRFS, p)
	committed = err == nil
	return digest, preserved, wrapRelayErr(p.WrapDstErr, err)
}

func pumpRemoteChunks(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort, emitter *Emitter, p RelayFileStreamParams) (security.Digest, error) {
	h := sha256.New()
	if p.Size == 0 {
		if err := dstRFS.WriteChunk(ctx, p.StagePath, 0, bytes.NewReader(nil), 0); err != nil {
			return algebraic.Zero[security.Digest](), wrapRelayErr(p.WrapDstErr, err)
		}
		if p.DirProgress == nil {
			emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, 0, 0, 0, p.StartedAt, "relay")
		}
		return DigestFromHash(h), nil
	}
	var offset, chunks int64
	for offset < p.Size {
		if err := ctx.Err(); err != nil {
			return algebraic.Zero[security.Digest](), err
		}
		want := min(p.ChunkSize, p.Size-offset)
		data, err := remotecanon.ReadChunkExact(ctx, srcRFS, p.SrcPath, offset, want)
		if err != nil {
			return algebraic.Zero[security.Digest](), wrapRelayErr(p.WrapSrcErr, err)
		}
		n := int64(len(data))
		if err := dstRFS.WriteChunk(ctx, p.StagePath, offset, bytes.NewReader(data), n); err != nil {
			return algebraic.Zero[security.Digest](), wrapRelayErr(p.WrapDstErr, err)
		}
		_, _ = h.Write(data)
		offset += n
		chunks++
		if p.DirProgress != nil {
			p.DirProgress.AddBytes(ctx, emitter, p.TransferID, fsm.TransferDirectionUpload, p.FilePath, n, uint64(offset), uint64(p.Size), 1, p.StartedAt, "relay")
		} else {
			emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, uint64(offset), uint64(p.Size), uint64(chunks), p.StartedAt, "relay")
		}
	}
	return DigestFromHash(h), nil
}

func commitRelayStage(ctx context.Context, dstRFS ports.RemoteFSPort, p RelayFileStreamParams) (bool, error) {
	if p.ApplyPerm {
		if err := dstRFS.Chmod(ctx, p.StagePath, p.Perm); err != nil {
			return false, err
		}
	}
	if err := dstRFS.RenameAtomic(ctx, p.StagePath, p.DstPath, p.RenameSpec); err != nil {
		return false, err
	}
	if p.PreserveTimes && ValidRFC3339(p.ModTime) {
		if err := dstRFS.Chtimes(ctx, p.DstPath, p.ModTime, p.ModTime); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}
