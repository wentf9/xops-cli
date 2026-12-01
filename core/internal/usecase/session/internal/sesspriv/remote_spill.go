package sesspriv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultRemoteSpillInlineBytes uint64 = 16 * 1024
	maxRemoteSpillBytes           uint64 = 10 << 20 // 10 MiB 远端落盘硬上限
	remoteSpillIDDomainTag               = "xops-mcp-remote-spill.v1"
	// RemoteSpillLexicalPlaceholder 是 Round-1 词法阶段声明的远端落盘目录占位符，
	// 供 Round-2 规范化替换为真实 <$HOME>/.cache/xops-mcp，避免非受保护目录误报路径存在性或递归范围漂移。
	RemoteSpillLexicalPlaceholder = "~/.cache/xops-mcp"
)

// ResolvedSpillPlan 保存经校验与归一化后的同租约远端输出落盘执行计划。
type ResolvedSpillPlan struct {
	Enabled        bool
	MaxInlineBytes uint64
	MaxSpillBytes  uint64
	ArtifactID     string
}

// ResolveRemoteSpillPlan 校验 RemoteSpillSpec 并确定性派生 ArtifactID（严禁门控前抽熵）。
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
		return ResolvedSpillPlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxSpillBytes"), domi18n.Uint64("value", maxSpill), domi18n.Int("min", 1), domi18n.Uint64("max", maxRemoteSpillBytes))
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

// SpillCaptureBuffer 线程安全地聚合 stdout/stderr 以便执行后在同租约内按需远端落盘。
type SpillCaptureBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	total    uint64
	maxBytes uint64
}

// NewSpillCaptureBuffer 构造带硬上限的远端落盘并发输出捕获缓冲。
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

// Snapshot 返回已捕获字节副本与累计输出总字节数。
func (b *SpillCaptureBuffer) Snapshot() ([]byte, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes()), b.total
}

// NewSpillTeeWriter 构造将写入同时透传至原始 io.Writer 并记录进 SpillCaptureBuffer 的写入器。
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

// RemoteFSOpener 定义打开远端 SFTP 文件系统的最小窄接口（*pool.Lease 与 ports.TransportConn 均满足）。
type RemoteFSOpener interface {
	OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error)
}

// MakeRemoteSpillCanonicalizer 构造 Round-2 规范化回调：在审批挑战签发前确定性解析并绑定
// <$HOME>/.cache/xops-mcp（严禁将随机 artifact_id 写入绑定，保障两步审批 Digest 100% 一致，
// 且当 $HOME=="/root" 时自动由受保护路径抬升 EffectiveRisk 至 RiskDangerous）。
func MakeRemoteSpillCanonicalizer(
	p *pool.Pool,
	connPlan plan.SealedConnectionPlan,
	baseBinding security.OperationBinding,
	innerCanon gate.CanonicalizeFunc,
) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		binding := baseBinding
		var extraPaths, extraRec []string
		var innerRisk algebraic.Option[security.RiskLevel]
		var innerVerdict algebraic.Option[security.Verdict]
		var innerFloor algebraic.Option[security.GuardrailDecision]
		if innerCanon != nil {
			innerRes, err := innerCanon(ctx)
			if err != nil {
				return gate.CanonicalizeResult{}, err
			}
			binding = innerRes.Binding
			extraPaths = append(extraPaths, innerRes.Paths...)
			extraRec = append(extraRec, innerRes.RecursivePaths...)
			innerRisk, innerVerdict, innerFloor = innerRes.Risk, innerRes.Verdict, innerRes.DecisionFloor
		}
		spillDir, err := probeRemoteSpillDir(ctx, p, connPlan)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		dirStr := spillDir.String()
		baseCan := stripString(binding.CanonicalPaths(), RemoteSpillLexicalPlaceholder)
		baseRec := stripString(binding.RecursivePaths(), RemoteSpillLexicalPlaceholder)
		canPaths := mergeSortedUniqueStrings(baseCan, append(stripString(extraPaths, RemoteSpillLexicalPlaceholder), dirStr))
		recPaths := mergeSortedUniqueStrings(baseRec, append(stripString(extraRec, RemoteSpillLexicalPlaceholder), dirStr))
		canBind, err := rebuildBindingWithPaths(binding, canPaths, recPaths)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		risk := security.RiskModerate
		if r, ok := innerRisk.Get(); ok {
			risk = risk.Join(r)
		}
		return gate.CanonicalizeResult{
			Binding: canBind, Paths: canPaths, RecursivePaths: recPaths,
			Risk: algebraic.Some(risk), Verdict: innerVerdict, DecisionFloor: innerFloor,
		}, nil
	}
}

func probeRemoteSpillDir(ctx context.Context, p *pool.Pool, connPlan plan.SealedConnectionPlan) (pathalg.RemotePath, error) {
	var spillDir pathalg.RemotePath
	err := p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		rfs, oErr := lease.OpenRemoteFS(leaseCtx)
		if oErr != nil {
			return oErr
		}
		defer func() { _ = rfs.Close() }()
		var rErr error
		spillDir, rErr = resolveRemoteSpillDir(leaseCtx, rfs)
		return rErr
	})
	return spillDir, err
}

func resolveRemoteSpillDir(ctx context.Context, rfs ports.RemoteFSPort) (pathalg.RemotePath, error) {
	dot, _ := pathalg.ParseRemotePath(".")
	home, err := rfs.RealPath(ctx, dot)
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	if !home.IsAbs() {
		return sessplan.ZeroVal[pathalg.RemotePath](), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyUCTransferRemoteAbs)
	}
	cacheName, err := pathalg.ParseRemoteName(".cache")
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	mcpName, err := pathalg.ParseRemoteName("xops-mcp")
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	return home.Join(cacheName, mcpName)
}

// PerformPostExecRemoteSpill 在同一执行租约内完成输出超阈值后的远端原子落盘；
// 任何后置 I/O、软链拒载或体积超限均降级为非致命 SpillError，完整保留 ExecutionOutcome。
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
	if total <= spillPlan.MaxInlineBytes {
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

func writeRemoteSpillFile(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	binding security.OperationBinding,
	strictVerify bool,
	artifactID string,
	data []byte,
) (pathalg.RemotePath, error) {
	spillDir, err := resolveRemoteSpillDir(ctx, rfs)
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	if strictVerify && !slices.Contains(binding.CanonicalPaths(), spillDir.String()) {
		return sessplan.ZeroVal[pathalg.RemotePath](), domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCSessSpillHomeDrift)
	}
	cacheDir := spillDir.Dir()
	if err := verifyAndCreateSpillDirs(ctx, rfs, cacheDir, spillDir); err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	fileName, err := pathalg.ParseRemoteName("exec-" + artifactID + ".log")
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	filePath, err := spillDir.Join(fileName)
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	writeSpec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	if err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
	}
	if _, err := rfs.WriteFileAtomic(ctx, filePath, writeSpec, bytes.NewReader(data)); err != nil {
		return sessplan.ZeroVal[pathalg.RemotePath](), err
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
