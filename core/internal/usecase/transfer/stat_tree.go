package transfer

import (
	"cmp"
	"context"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
	"strconv"
)

type StatTreeRequest struct {
	CallBase
	Path           pathalg.RemotePath
	FollowSymlinks bool
	TreeDepth      int
	MaxEntries     int
	IgnorePatterns []string
}

type StatTreeResult struct {
	Root      ports.RemoteFileStat
	Entries   []StatTreeEntry
	Truncated bool
}

func (s *Service) StatTree(ctx context.Context, req StatTreeRequest) (StatTreeResult, error) {
	defer closeStream(req.OperationStream)
	cfg, preErr := xfrcore.ValidateStatTreeConfig(req.FollowSymlinks, req.TreeDepth, req.MaxEntries, req.IgnorePatterns)
	hop, err := s.validateRemotePathOp(ctx, req.CallBase, req.Path)
	if err = cmp.Or(err, preErr); err != nil {
		return StatTreeResult{}, err
	}
	params := map[string]string{
		"tree_depth":  strconv.Itoa(req.TreeDepth),
		"max_entries": strconv.Itoa(cfg.MaxEntries),
	}
	var paths, recPaths []pathalg.RemotePath
	if req.TreeDepth > 0 {
		recPaths = []pathalg.RemotePath{req.Path}
	} else {
		paths = []pathalg.RemotePath{req.Path}
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "file", action: "stat_tree",
		paths:          paths,
		recursivePaths: recPaths,
		params:         params, defaultRisk: security.RiskSafe,
		summary:      "file stat_tree " + req.Path.String(),
		canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileRead](ctx, s, spec, func(
		opCtx context.Context,
		_ gate.Authorized[security.CapFileRead],
		rfs ports.RemoteFSPort,
		_ *xfrcore.Emitter,
	) (StatTreeResult, error) {
		root, entries, truncated, err := xfrcore.RunStatTreeBFS(opCtx, rfs, req.Path, cfg)
		if err != nil {
			return StatTreeResult{}, err
		}
		return StatTreeResult{Root: root, Entries: entries, Truncated: truncated}, nil
	})
}
