package complete

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

const (
	defaultCacheTTL     = 2 * time.Second
	defaultMaxCacheDirs = 32
)

// Entry 表示远端或本机目录列举返回的单个补全候选项。
type Entry struct {
	Name  string
	IsDir bool
}

// DirLister 为补全器提供指定目录（空串表示当前工作目录）的只读条目查询回调。
type DirLister func(ctx context.Context, dir string) ([]Entry, error)

// Config 定义补全器初始化参数。
type Config struct {
	Commands         []string
	ListRemote       DirLister
	ListLocal        DirLister
	DeferRemoteFetch bool // 为 true 时远端目录缓存未命中仅返回 NeedRemoteDir，交由调用方退场 raw 模式后在 cooked 模式拉取
	CacheTTL         time.Duration
	Clock            func() time.Time
}

// Result 描述单次 Tab 补全计算结果：包含替换区间（按 rune 索引）、候选展示文本与公共前缀替换串。
type Result struct {
	ReplaceStart     int      // 被替换 token 在行内的起始 rune 下标
	ReplaceEnd       int      // 被替换 token 在行内的结束 rune 下标（通常为光标位置）
	Candidates       []string // 原始展示候选列表（已排序，目录带 '/' 后缀）
	Replacement      string   // 公共前缀或唯一候选的已转义可插入文本
	SingleExact      bool     // 仅命中唯一候选项
	AppendSpace      bool     // 唯一非目录候选命中后建议追加空格
	NeedRemoteDir    string   // DeferRemoteFetch 启用且远端目录缓存未命中时的待拉取目录
	HasNeedRemoteDir bool     // 为 true 表示需退出 raw 模式后再拉取 NeedRemoteDir
}

type cacheEntry struct {
	entries []Entry
	at      time.Time
}

// Completer 为交互式 SFTP Shell 计算命令名、远端路径与本机路径补全，并维护有界短 TTL 远端目录缓存。
type Completer struct {
	commands         []string
	listRemote       DirLister
	listLocal        DirLister
	deferRemoteFetch bool
	cacheTTL         time.Duration
	clock            func() time.Time
	cache            map[string]cacheEntry
}

// New 构造补全器实例；默认远端目录缓存 TTL 为 2s，容量上限 32 个目录。
func New(cfg Config) *Completer {
	cmds := slices.Clone(cfg.Commands)
	slices.Sort(cmds)
	cmds = slices.Compact(cmds)
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	return &Completer{
		commands:         cmds,
		listRemote:       cfg.ListRemote,
		listLocal:        cfg.ListLocal,
		deferRemoteFetch: cfg.DeferRemoteFetch,
		cacheTTL:         ttl,
		clock:            clk,
		cache:            make(map[string]cacheEntry),
	}
}

// PutRemoteCache 将在 cooked 模式下预取到的远端目录条目写入短 TTL 缓存（含空结果占位，防止失败时重复循环）。
func (c *Completer) PutRemoteCache(dir string, entries []Entry) {
	if c == nil {
		return
	}
	if len(c.cache) >= defaultMaxCacheDirs {
		clear(c.cache)
	}
	c.cache[dir] = cacheEntry{entries: slices.Clone(entries), at: c.clock()}
}

// InvalidateCache 清空远端目录补全缓存（在 cd 或远端变更命令完成后调用）。
func (c *Completer) InvalidateCache() {
	if c == nil {
		return
	}
	clear(c.cache)
}

// Complete 基于当前行缓冲 runes 与光标位置 cursor（按 rune 下标）计算 Tab 补全结果。
func (c *Completer) Complete(ctx context.Context, runes []rune, cursor int) Result {
	if c == nil {
		return Result{}
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}
	state := scanCursorContext(runes[:cursor])
	if state.tokenIndex == 0 && !state.afterBang {
		return c.completeCommand(state, cursor)
	}
	target := classifyArgDomain(state.cmdName, state.posArgsBefore, state.afterBang)
	if target == domainNone {
		return Result{ReplaceStart: state.tokenStart, ReplaceEnd: cursor}
	}
	return c.completePath(ctx, target, state, cursor)
}

func (c *Completer) completeCommand(st cursorContext, cursor int) Result {
	prefix := strings.ToLower(st.rawToken)
	var matches []string
	for _, cmd := range c.commands {
		if strings.HasPrefix(cmd, prefix) {
			matches = append(matches, cmd)
		}
	}
	if len(matches) == 0 {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor}
	}
	common := longestCommonPrefix(matches)
	return Result{
		ReplaceStart: st.tokenStart,
		ReplaceEnd:   cursor,
		Candidates:   matches,
		Replacement:  formatToken(common, st.quoteChar, len(matches) == 1),
		SingleExact:  len(matches) == 1,
		AppendSpace:  len(matches) == 1,
	}
}

func (c *Completer) completePath(ctx context.Context, domain pathDomain, st cursorContext, cursor int) Result {
	dirPart, basePrefix := splitPathForCompletion(st.rawToken, domain == domainLocal)
	entries, needDir, needFetch, err := c.fetchEntries(ctx, domain, dirPart)
	if needFetch {
		return Result{
			ReplaceStart:     st.tokenStart,
			ReplaceEnd:       cursor,
			NeedRemoteDir:    needDir,
			HasNeedRemoteDir: true,
		}
	}
	if err != nil || len(entries) == 0 {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor}
	}
	matched := filterMatchingEntries(entries, basePrefix)
	if len(matched) == 0 {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor}
	}
	slices.SortFunc(matched, func(a, b Entry) int { return cmp.Compare(a.Name, b.Name) })
	display := make([]string, len(matched))
	full := make([]string, len(matched))
	for i, e := range matched {
		name := e.Name
		if e.IsDir {
			name += "/"
		}
		display[i] = name
		full[i] = dirPart + name
	}
	common := longestCommonPrefix(full)
	single := len(matched) == 1
	isDir := single && matched[0].IsDir
	return Result{
		ReplaceStart: st.tokenStart,
		ReplaceEnd:   cursor,
		Candidates:   display,
		Replacement:  formatToken(common, st.quoteChar, single && !isDir),
		SingleExact:  single,
		AppendSpace:  single && !isDir,
	}
}

func filterMatchingEntries(entries []Entry, basePrefix string) []Entry {
	showHidden := strings.HasPrefix(basePrefix, ".")
	var matched []Entry
	for _, e := range entries {
		if !showHidden && strings.HasPrefix(e.Name, ".") {
			continue
		}
		if strings.HasPrefix(e.Name, basePrefix) {
			matched = append(matched, e)
		}
	}
	return matched
}

func (c *Completer) fetchEntries(ctx context.Context, domain pathDomain, dirPart string) ([]Entry, string, bool, error) {
	dir := strings.TrimSuffix(dirPart, "/")
	if dirPart == "/" {
		dir = "/"
	}
	if domain == domainLocal {
		if c.listLocal == nil {
			return nil, "", false, nil
		}
		entries, err := c.listLocal(ctx, dir)
		return entries, "", false, err
	}
	now := c.clock()
	if ce, ok := c.cache[dir]; ok && now.Sub(ce.at) <= c.cacheTTL {
		return ce.entries, "", false, nil
	}
	if c.deferRemoteFetch {
		return nil, dir, true, nil
	}
	if c.listRemote == nil {
		return nil, "", false, nil
	}
	entries, err := c.listRemote(ctx, dir)
	if err != nil {
		return nil, "", false, err
	}
	c.PutRemoteCache(dir, entries)
	return entries, "", false, nil
}

func splitPathForCompletion(raw string, allowBackslash bool) (dirPart, basePrefix string) {
	norm := raw
	if allowBackslash {
		norm = strings.ReplaceAll(raw, `\`, "/")
	}
	idx := strings.LastIndexByte(norm, '/')
	if idx < 0 {
		return "", norm
	}
	return norm[:idx+1], norm[idx+1:]
}

func longestCommonPrefix(items []string) string {
	if len(items) == 0 {
		return ""
	}
	prefix := []rune(items[0])
	for _, s := range items[1:] {
		rs := []rune(s)
		n := min(len(prefix), len(rs))
		i := 0
		for i < n && prefix[i] == rs[i] {
			i++
		}
		prefix = prefix[:i]
		if len(prefix) == 0 {
			return ""
		}
	}
	return string(prefix)
}
