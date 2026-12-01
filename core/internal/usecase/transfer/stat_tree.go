package transfer

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

// StatTreeRequest 描述单租约有界过滤目录树遍历（MCP file stat tree_depth 0..2）的强类型输入（ADR-020）。
type StatTreeRequest struct {
	CallBase
	Path           pathalg.RemotePath
	FollowSymlinks bool
	TreeDepth      int      // 0..2（0 仅返回目标自身元信息）
	MaxEntries     int      // 0 默认 100，硬上限 500
	IgnorePatterns []string // 可选：目录/文件名 glob 忽略模式
}

// StatTreeResult 描述单租约 StatTree 遍历产出的根节点元信息、有界子条目与截断标记。
type StatTreeResult struct {
	Root      ports.RemoteFileStat
	Entries   []StatTreeEntry
	Truncated bool
}

// StatTree 在单次 gate.WithAuthorized[CapFileRead] + 单次 pool.WithLease + 单条 SFTP 会话内
// 执行有界广度优先目录树遍历（tree_depth 0..2、max_entries 默认 100/上限 500、glob 过滤且不跟软链递归），
// 彻底消除 N+1 会话与 N+1 审计放大。
func (s *Service) StatTree(ctx context.Context, req StatTreeRequest) (StatTreeResult, error) {
	defer closeStream(req.OperationStream)
	cfg, preErr := xfrcore.ValidateStatTreeConfig(req.FollowSymlinks, req.TreeDepth, req.MaxEntries, req.IgnorePatterns)
	hop, err := s.validateRemotePathOp(ctx, req.CallBase, req.Path)
	if err = xfrcore.FirstErr(err, preErr); err != nil {
		return StatTreeResult{}, err
	}
	params := map[string]string{
		"tree_depth":  strconv.Itoa(req.TreeDepth),
		"max_entries": strconv.Itoa(cfg.MaxEntries),
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "file", action: "stat_tree",
		paths:          xfrcore.PickIf(req.TreeDepth > 0, nil, []pathalg.RemotePath{req.Path}),
		recursivePaths: xfrcore.PickIf(req.TreeDepth > 0, []pathalg.RemotePath{req.Path}, nil),
		params:         params, defaultRisk: security.RiskSafe,
		summary:      "file stat_tree " + req.Path.String(),
		canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileRead](ctx, s, spec, func(opCtx context.Context, _ gate.Authorized[security.CapFileRead], rfs ports.RemoteFSPort, _ *xfrcore.Emitter) (StatTreeResult, error) {
		root, entries, truncated, err := xfrcore.RunStatTreeBFS(opCtx, rfs, req.Path, cfg)
		if err != nil {
			return StatTreeResult{}, err
		}
		return StatTreeResult{Root: root, Entries: entries, Truncated: truncated}, nil
	})
}
