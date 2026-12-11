package complete

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultCacheTTL     = 2 * time.Second
	defaultMaxCacheDirs = 32
)

type Entry struct {
	Name  string
	IsDir bool
}

type Candidate struct {
	Display     string
	Replacement string
	IsDir       bool
}

type DirLister func(ctx context.Context, dir string) ([]Entry, error)

type Config struct {
	Commands         []string
	ListRemote       DirLister
	ListLocal        DirLister
	ResolveRemoteDir func(dir string) string
	CacheTTL         time.Duration
	Clock            func() time.Time
}

type Result struct {
	ReplaceStart int
	ReplaceEnd   int
	Candidates   []string
	Items        []Candidate
	Replacement  string
	SingleExact  bool
	AppendSpace  bool
	Err          error
}

type cacheEntry struct {
	entries []Entry
	at      time.Time
}

type Completer struct {
	commands         []string
	listRemote       DirLister
	listLocal        DirLister
	resolveRemoteDir func(dir string) string
	cacheTTL         time.Duration
	clock            func() time.Time
	cacheMu          sync.Mutex
	cacheGen         uint64
	cache            map[string]cacheEntry
}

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
		resolveRemoteDir: cfg.ResolveRemoteDir,
		cacheTTL:         ttl,
		clock:            clk,
		cache:            make(map[string]cacheEntry),
	}
}

func (c *Completer) InvalidateCache() {
	if c == nil {
		return
	}
	c.cacheMu.Lock()
	c.cacheGen++
	clear(c.cache)
	c.cacheMu.Unlock()
}

func (c *Completer) currentGen() uint64 {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	return c.cacheGen
}

func (c *Completer) remoteCacheKey(dir string) string {
	if c.resolveRemoteDir != nil {
		return c.resolveRemoteDir(dir)
	}
	return dir
}

func (c *Completer) putRemoteCacheIfGen(cacheKey string, entries []Entry, gen uint64) {
	if c == nil {
		return
	}
	now := c.clock()
	cloned := slices.Clone(entries)
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	if len(c.cache) >= defaultMaxCacheDirs {
		clear(c.cache)
	}
	c.cache[cacheKey] = cacheEntry{entries: cloned, at: now}
}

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
	state := scanCursorContext(runes, cursor)
	if state.inComment {
		return Result{ReplaceStart: cursor, ReplaceEnd: cursor}
	}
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
	items := make([]Candidate, len(matches))
	for i, cmd := range matches {
		items[i] = Candidate{
			Display:     cmd,
			Replacement: FormatToken(cmd, st.quoteChar, true),
			IsDir:       false,
		}
	}
	common := longestCommonPrefix(matches)
	return Result{
		ReplaceStart: st.tokenStart,
		ReplaceEnd:   cursor,
		Candidates:   matches,
		Items:        items,
		Replacement:  FormatToken(common, st.quoteChar, len(matches) == 1),
		SingleExact:  len(matches) == 1,
		AppendSpace:  len(matches) == 1,
	}
}

func (c *Completer) completePath(ctx context.Context, domain pathDomain, st cursorContext, cursor int) Result {
	dirPart, basePrefix := splitPathForCompletion(st.rawToken, domain == domainLocal)
	entries, err := c.fetchEntries(ctx, domain, dirPart)
	if err != nil {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor, Err: err}
	}
	if len(entries) == 0 {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor}
	}
	matched := filterMatchingEntries(entries, basePrefix)
	if len(matched) == 0 {
		return Result{ReplaceStart: st.tokenStart, ReplaceEnd: cursor}
	}
	slices.SortFunc(matched, func(a, b Entry) int { return cmp.Compare(a.Name, b.Name) })
	display := make([]string, len(matched))
	full := make([]string, len(matched))
	items := make([]Candidate, len(matched))
	for i, e := range matched {
		name := e.Name
		if e.IsDir {
			name += "/"
		}
		display[i] = name
		full[i] = dirPart + name
		items[i] = Candidate{
			Display:     name,
			Replacement: FormatToken(full[i], st.quoteChar, !e.IsDir),
			IsDir:       e.IsDir,
		}
	}
	common := longestCommonPrefix(full)
	single := len(matched) == 1
	isDir := single && matched[0].IsDir
	return Result{
		ReplaceStart: st.tokenStart,
		ReplaceEnd:   cursor,
		Candidates:   display,
		Items:        items,
		Replacement:  FormatToken(common, st.quoteChar, single && !isDir),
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

func (c *Completer) fetchEntries(ctx context.Context, domain pathDomain, dirPart string) ([]Entry, error) {
	dir := trimCompletionDir(dirPart)
	if domain == domainLocal {
		if c.listLocal == nil {
			return nil, nil
		}
		return c.listLocal(ctx, dir)
	}
	gen := c.currentGen()
	cacheKey := c.remoteCacheKey(dir)
	if entries, ok := c.lookupRemoteCache(cacheKey); ok {
		return entries, nil
	}
	if c.listRemote == nil {
		return nil, nil
	}
	entries, err := c.listRemote(ctx, dir)
	if err != nil {
		return nil, err
	}
	if ctx.Err() == nil {
		c.putRemoteCacheIfGen(cacheKey, entries, gen)
	}
	return entries, nil
}

func (c *Completer) lookupRemoteCache(dir string) ([]Entry, bool) {
	now := c.clock()
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	ce, ok := c.cache[dir]
	if !ok || now.Sub(ce.at) > c.cacheTTL {
		return nil, false
	}
	return slices.Clone(ce.entries), true
}

func trimCompletionDir(dirPart string) string {
	if dirPart == "/" || isWindowsDriveSlash(dirPart) {
		return dirPart
	}
	return strings.TrimSuffix(dirPart, "/")
}

func isWindowsDriveSlash(s string) bool {
	if len(s) != 3 || s[1] != ':' || s[2] != '/' {
		return false
	}
	return (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')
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
