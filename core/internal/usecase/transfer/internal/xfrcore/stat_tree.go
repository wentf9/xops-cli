package xfrcore

import (
	"context"
	"io/fs"
	"path"
	"slices"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxStatTreeDepth          = 2
	DefaultStatTreeMaxEntries = 100
	MaxStatTreeEntries        = 500
)

// StatTreeEntry 描述单租约 StatTree BFS 目录树遍历产出的单个条目元信息快照。
type StatTreeEntry struct {
	Path     pathalg.RemotePath
	RelPath  string
	Name     string
	FileType ports.RemoteFileType
	Size     int64
	Mode     fs.FileMode
	ModTime  time.Time
	Depth    int
}

// StatTreeConfig 封装 StatTree 校验并归一化后的遍历参数。
type StatTreeConfig struct {
	FollowSymlinks bool
	TreeDepth      int
	MaxEntries     int
	IgnorePatterns []string
}

// ValidateStatTreeConfig 校验 tree_depth (0..2)、max_entries (0..500) 与 ignore_patterns glob 语法合法性。
func ValidateStatTreeConfig(followSymlinks bool, treeDepth, maxEntries int, ignorePatterns []string) (StatTreeConfig, error) {
	if treeDepth < 0 || treeDepth > MaxStatTreeDepth {
		return StatTreeConfig{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "TreeDepth"), domi18n.Int("value", treeDepth), domi18n.Int("min", 0), domi18n.Int("max", MaxStatTreeDepth))
	}
	if maxEntries < 0 || maxEntries > MaxStatTreeEntries {
		return StatTreeConfig{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxEntries"), domi18n.Int("value", maxEntries), domi18n.Int("min", 0), domi18n.Int("max", MaxStatTreeEntries))
	}
	if maxEntries == 0 {
		maxEntries = DefaultStatTreeMaxEntries
	}
	cleanPats := make([]string, 0, len(ignorePatterns))
	for _, pat := range ignorePatterns {
		if pat == "" {
			continue
		}
		if _, err := path.Match(pat, "probe"); err != nil {
			return StatTreeConfig{}, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "IgnorePatterns"), domi18n.BoundStr("value", pat))
		}
		cleanPats = append(cleanPats, pat)
	}
	return StatTreeConfig{
		FollowSymlinks: followSymlinks,
		TreeDepth:      treeDepth,
		MaxEntries:     maxEntries,
		IgnorePatterns: cleanPats,
	}, nil
}

type bfsQueueItem struct {
	dir   pathalg.RemotePath
	rel   string
	depth int
}

// RunStatTreeBFS 在单条已借用 RemoteFSPort 上执行确定性广度优先目录遍历：
//   - 深度硬限 0..2，条目数硬限 max_entries（默认 100 / 上限 500）；
//   - 按名称字典序排序并过滤 ignore_patterns；
//   - 严禁跟随符号链接进入子目录（仅对真实 RemoteFileDir 入队）。
func RunStatTreeBFS(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	rootPath pathalg.RemotePath,
	cfg StatTreeConfig,
) (ports.RemoteFileStat, []StatTreeEntry, bool, error) {
	statFn := rfs.Lstat
	if cfg.FollowSymlinks {
		statFn = rfs.Stat
	}
	rootStat, err := statFn(ctx, rootPath)
	if err != nil {
		return ZeroVal[ports.RemoteFileStat](), nil, false, err
	}
	if cfg.TreeDepth == 0 || !rootStat.IsDir() {
		return rootStat, nil, false, nil
	}
	var out []StatTreeEntry
	queue := []bfsQueueItem{{dir: rootPath, rel: "", depth: 0}}
	truncated := false
	for len(queue) > 0 && !truncated {
		if err := ctx.Err(); err != nil {
			return ZeroVal[ports.RemoteFileStat](), nil, false, err
		}
		cur := queue[0]
		queue = queue[1:]
		nextQueue, trunc, err := visitStatTreeDir(ctx, rfs, cur, cfg, &out)
		if err != nil {
			return ZeroVal[ports.RemoteFileStat](), nil, false, err
		}
		truncated = trunc
		queue = append(queue, nextQueue...)
	}
	return rootStat, out, truncated, nil
}

func visitStatTreeDir(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	cur bfsQueueItem,
	cfg StatTreeConfig,
	out *[]StatTreeEntry,
) ([]bfsQueueItem, bool, error) {
	entries, err := rfs.ReadDir(ctx, cur.dir)
	if err != nil {
		return nil, false, err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	var next []bfsQueueItem
	for _, ent := range sorted {
		name := ent.Name().String()
		ignored, mErr := matchesAnyGlob(name, cfg.IgnorePatterns)
		if mErr != nil {
			return nil, false, mErr
		}
		if ignored {
			continue
		}
		if len(*out) >= cfg.MaxEntries {
			return next, true, nil
		}
		childPath, jErr := cur.dir.Join(ent.Name())
		if jErr != nil {
			return nil, false, jErr
		}
		rel := name
		if cur.rel != "" {
			rel = cur.rel + "/" + name
		}
		*out = append(*out, StatTreeEntry{
			Path:     childPath,
			RelPath:  rel,
			Name:     name,
			FileType: ent.FileType(),
			Size:     ent.Size(),
			Mode:     ent.Mode(),
			ModTime:  ent.ModTime(),
			Depth:    cur.depth + 1,
		})
		if ent.FileType() == ports.RemoteFileDir && cur.depth+1 < cfg.TreeDepth {
			next = append(next, bfsQueueItem{dir: childPath, rel: rel, depth: cur.depth + 1})
		}
	}
	return next, false, nil
}

func matchesAnyGlob(name string, patterns []string) (bool, error) {
	for _, pat := range patterns {
		ok, err := path.Match(pat, name)
		if err != nil {
			return false, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "IgnorePatterns"), domi18n.BoundStr("value", pat))
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}
