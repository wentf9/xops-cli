package xfrcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MinRelayChunkSize     int64 = 64 << 10  // 64 KiB 远端中继最小有界内存块
	DefaultRelayChunkSize int64 = 128 << 10 // 128 KiB 远端中继默认有界内存块
	MaxRelayChunkSize     int64 = 256 << 10 // 256 KiB 远端中继最大有界内存块
	relayPlansDigestTag         = "xops.transfer.relay.plans.v1"
	batchPlansDigestTag         = "xops.transfer.batch.plans.v1"
)

// ResolveRelayChunkSize 校验并归一化远端流式直转内存滑窗大小（默认 128 KiB，范围 64 KiB..256 KiB）。
func ResolveRelayChunkSize(requested int64) (int64, error) {
	if requested == 0 {
		return DefaultRelayChunkSize, nil
	}
	if requested < MinRelayChunkSize || requested > MaxRelayChunkSize {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "ChunkSize"), domi18n.Int64("value", requested), domi18n.Int64("min", MinRelayChunkSize), domi18n.Int64("max", MaxRelayChunkSize))
	}
	return requested, nil
}

// PlansShareIntermediateHop 判定两条不同 PlanDigest 的连接计划是否共享任意同一跳板 HopDigest，
// 用于在连接池报 ErrCapacityExceeded 时补充 MaxConnsPerHop 容量提示。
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

// DigestRelayPlans 计算双端连接计划的确定性组合摘要，用于双计划 OperationBinding 绑定。
func DigestRelayPlans(src, dst plan.SealedConnectionPlan) security.Digest {
	h := sha256.New()
	writeHashLP(h, relayPlansDigestTag)
	writeHashLP(h, src.PlanDigest().String())
	writeHashLP(h, dst.PlanDigest().String())
	return DigestFromHash(h)
}

// DigestBatchPlans 计算批量 SCP 排序目标集合的确定性 Merkle 摘要，锚定全目标 NodeID 与 PlanDigest。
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

// IsSameRemoteAnchor 判定同一远端主机上的两个文件状态是否指向同一 (dev, ino) 物理文件。
func IsSameRemoteAnchor(src, dst ports.RemoteFileStat) bool {
	return src.IsValid() && dst.IsValid() &&
		src.Anchor().HasDevIno() && dst.Anchor().HasDevIno() &&
		src.Anchor().Dev() == dst.Anchor().Dev() && src.Anchor().Ino() == dst.Anchor().Ino()
}

// IsRemoteSubtreeOverlap 判定规范化后的目的目录是否落入源目录子树内（dst == src 或 dst 位于 src/ 下）。
func IsRemoteSubtreeOverlap(srcCanon, dstCanon pathalg.RemotePath) bool {
	if !srcCanon.IsValid() || !dstCanon.IsValid() {
		return false
	}
	s, d := srcCanon.String(), dstCanon.String()
	if s == "/" {
		return true
	}
	return d == s || strings.HasPrefix(d, s+"/")
}

// PlannedRelayDir / PlannedRelayFile / RelayTreePlan 封装远端递归直转第一阶段只读快照规划结果。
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

// WalkRemoteSourceTree 在第一阶段只读遍历源端目录树（拒绝符号链接，校验 MaxFiles、目录数与深度上限 64 及 MaxTotalBytes），
// 确保写入目的端之前完整冻结拷贝清单，杜绝边读边写引发自包含递归放大或空子树栈耗尽 DoS。
func WalkRemoteSourceTree(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	dstDir pathalg.RemotePath,
	preserveMode bool,
	pl *RelayTreePlan,
) error {
	return walkRemoteSourceTreeDepth(ctx, srcRFS, srcDir, srcStat, dstDir, preserveMode, 0, pl)
}

func walkRemoteSourceTreeDepth(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	dstDir pathalg.RemotePath,
	preserveMode bool,
	depth int,
	pl *RelayTreePlan,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxRelayWalkDepth {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "relay_depth"), domi18n.Int("count", depth), domi18n.Int("limit", maxRelayWalkDepth))
	}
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
		if err := walkRemoteSourceEntry(ctx, srcRFS, srcDir, dstDir, ent, preserveMode, depth, pl); err != nil {
			return err
		}
	}
	return nil
}

func walkRemoteSourceEntry(
	ctx context.Context,
	srcRFS ports.RemoteFSPort,
	srcDir, dstDir pathalg.RemotePath,
	ent ports.RemoteDirEntry,
	preserveMode bool,
	depth int,
	pl *RelayTreePlan,
) error {
	childSrc, e1 := srcDir.Join(ent.Name())
	childDst, e2 := dstDir.Join(ent.Name())
	if err := FirstErr(e1, e2); err != nil {
		return err
	}
	lst, err := srcRFS.Lstat(ctx, childSrc)
	if err != nil {
		return err
	}
	switch {
	case lst.IsSymlink():
		return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", childSrc.String()))
	case lst.IsDir():
		return walkRemoteSourceTreeDepth(ctx, srcRFS, childSrc, lst, childDst, preserveMode, depth+1, pl)
	case lst.IsRegular():
		if len(pl.Files)+1 > pl.MaxFiles {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "files"), domi18n.Int("count", len(pl.Files)+1), domi18n.Int("limit", pl.MaxFiles))
		}
		if uint64(lst.Size()) > pl.MaxBytes || pl.TotalBytes > pl.MaxBytes-uint64(lst.Size()) {
			return domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "relay_bytes"), domi18n.Uint64("size", pl.TotalBytes+uint64(lst.Size())), domi18n.Uint64("limit", pl.MaxBytes))
		}
		pl.TotalBytes += uint64(lst.Size())
		perm := fs.FileMode(0o644)
		if preserveMode && lst.Perm() != 0 {
			perm = lst.Perm()
		}
		pl.Files = append(pl.Files, PlannedRelayFile{Src: childSrc, Dst: childDst, Size: lst.Size(), Perm: perm, ModTime: lst.ModTime()})
		return nil
	default:
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", childSrc.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
	}
}

// RelayFileStreamParams 封装单文件纯内存流式远端直转（0 本地临时文件）的读写与原子提交参数。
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
}

// StreamRemoteToRemoteFile 使用有界内存滑窗从 srcRFS 流式泵送至 dstRFS 暂存文件，
// 全程零本地临时文件，完成 SHA-256 端到端校验并原子重命名落位。
func StreamRemoteToRemoteFile(
	ctx context.Context,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *Emitter,
	p RelayFileStreamParams,
) (security.Digest, bool, error) {
	if p.Size < 0 || uint64(p.Size) > fsm.MaxTransferBytes {
		return ZeroVal[security.Digest](), false, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_file"), domi18n.Int64("size", p.Size), domi18n.Uint64("limit", fsm.MaxTransferBytes))
	}
	committed := false
	defer func() {
		if !committed {
			_ = dstRFS.Remove(context.WithoutCancel(ctx), p.StagePath)
		}
	}()
	digest, err := pumpRemoteChunks(ctx, srcRFS, dstRFS, emitter, p)
	if err != nil {
		return ZeroVal[security.Digest](), false, err
	}
	if expDig, ok := p.ExpectedDigest.Get(); ok && !expDig.Equal(digest) {
		return ZeroVal[security.Digest](), false, domi18n.EF(ErrDigestMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "sha256"), domi18n.Str("expected", expDig.String()), domi18n.Str("actual", digest.String()))
	}
	if p.Size > 0 {
		stageDig, hErr := remotecanon.HashRemoteStage(ctx, dstRFS, algebraic.Some(p.StagePath), uint64(p.Size), p.ChunkSize, ErrInvalidRequest)
		if hErr != nil {
			return ZeroVal[security.Digest](), false, hErr
		}
		if !stageDig.Equal(digest) {
			return ZeroVal[security.Digest](), false, domi18n.EF(ErrDigestMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "sha256"), domi18n.Str("expected", digest.String()), domi18n.Str("actual", stageDig.String()))
		}
	}
	preserved, err := commitRelayStage(ctx, dstRFS, p)
	committed = err == nil
	return digest, preserved, err
}

func pumpRemoteChunks(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort, emitter *Emitter, p RelayFileStreamParams) (security.Digest, error) {
	h := sha256.New()
	if p.Size == 0 {
		if err := dstRFS.WriteChunk(ctx, p.StagePath, 0, bytes.NewReader(nil), 0); err != nil {
			return ZeroVal[security.Digest](), err
		}
		emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, 0, 0, 0, p.StartedAt, "relay")
		return DigestFromHash(h), nil
	}
	var offset, chunks int64
	for offset < p.Size {
		if err := ctx.Err(); err != nil {
			return ZeroVal[security.Digest](), err
		}
		want := min(p.ChunkSize, p.Size-offset)
		data, err := remotecanon.ReadChunkExact(ctx, srcRFS, p.SrcPath, offset, want)
		if err != nil {
			return ZeroVal[security.Digest](), err
		}
		if err := dstRFS.WriteChunk(ctx, p.StagePath, offset, bytes.NewReader(data), int64(len(data))); err != nil {
			return ZeroVal[security.Digest](), err
		}
		_, _ = h.Write(data)
		offset += int64(len(data))
		chunks++
		emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, uint64(offset), uint64(p.Size), uint64(chunks), p.StartedAt, "relay")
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
