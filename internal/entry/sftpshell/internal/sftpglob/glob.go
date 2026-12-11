// Package sftpglob 提供交互式 SFTP Shell 共享的有界多级通配符展开引擎。
package sftpglob

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	MaxGlobMatches = 1000
	MaxGlobDepth   = 16
	MaxGlobDirs    = 256
)

type Entry struct {
	Name  string
	IsDir bool
}

type DirLister func(ctx context.Context, dir string) ([]Entry, error)

type Budget struct {
	MaxMatches int
	MaxDepth   int
	MaxDirs    int
	Matches    int
	Dirs       int
}

func (b *Budget) limits() (maxMatches, maxDepth, maxDirs int) {
	maxMatches, maxDepth, maxDirs = MaxGlobMatches, MaxGlobDepth, MaxGlobDirs
	if b == nil {
		return maxMatches, maxDepth, maxDirs
	}
	if b.MaxMatches > 0 {
		maxMatches = b.MaxMatches
	}
	if b.MaxDepth > 0 {
		maxDepth = b.MaxDepth
	}
	if b.MaxDirs > 0 {
		maxDirs = b.MaxDirs
	}
	return maxMatches, maxDepth, maxDirs
}

func CompileSegmentMatchPattern(seg sftpparse.ParsedToken) string {
	raw := seg.Literal()
	runes := []rune(raw)
	var b strings.Builder
	b.Grow(len(raw) + 4)
	for i, r := range runes {
		if !seg.IsWildAt(i) && (r == '\\' || r == '*' || r == '?' || r == '[') {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func ExpandSegments(
	ctx context.Context,
	pattern sftpparse.ParsedToken,
	allowBackslash bool,
	lister DirLister,
	budget *Budget,
	errSyntax, errNotFound error,
) ([]string, error) {
	rawPattern := pattern.RawPattern()
	if ctx == nil || lister == nil {
		return nil, i18n.EF(errSyntax, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
	}
	if budget == nil {
		budget = &Budget{}
	}
	plan, err := buildExpandPlan(pattern, allowBackslash, budget, errSyntax)
	if err != nil {
		return nil, err
	}
	exp := segmentExpander{
		rawPattern:  rawPattern,
		lister:      lister,
		budget:      budget,
		errSyntax:   errSyntax,
		errNotFound: errNotFound,
		plan:        plan,
	}
	return exp.run(ctx)
}

type expandPlan struct {
	baseDir  string
	tailSegs []sftpparse.ParsedToken
	dirOnly  bool
}

func buildExpandPlan(tok sftpparse.ParsedToken, allowBackslash bool, budget *Budget, errSyntax error) (expandPlan, error) {
	rawPattern := tok.RawPattern()
	if rawPattern == "" {
		return expandPlan{}, i18n.EF(errSyntax, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
	}
	runes := []rune(tok.Literal())
	wild := tok.WildMask()
	if allowBackslash {
		for i, r := range runes {
			if r == '\\' {
				runes[i] = '/'
			}
		}
	}
	rootPrefix, restStart := splitRootPrefixRunes(runes, allowBackslash)
	dirOnly := len(runes) > 0 && runes[len(runes)-1] == '/' && restStart < len(runes)
	segs := splitCleanSegmentTokens(runes[restStart:], sliceWildMask(wild, restStart, len(runes)))
	if len(segs) == 0 {
		return expandPlan{}, i18n.EF(errSyntax, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
	}
	firstMeta := findFirstMetaSegment(segs)
	if firstMeta < 0 {
		firstMeta = len(segs) - 1
	}
	_, maxDepth, _ := budget.limits()
	tail := segs[firstMeta:]
	if len(tail) > maxDepth {
		return expandPlan{}, i18n.EF(errSyntax, i18n.KeySFTPGlobDepthExceeded,
			i18n.BoundStr("pattern", rawPattern),
			i18n.Int("max", maxDepth),
		)
	}
	if err := validatePatternSegments(tail, rawPattern, errSyntax); err != nil {
		return expandPlan{}, err
	}
	baseDir := buildBaseDir(rootPrefix, segs[:firstMeta])
	return expandPlan{baseDir: baseDir, tailSegs: tail, dirOnly: dirOnly}, nil
}

type segmentExpander struct {
	rawPattern  string
	lister      DirLister
	budget      *Budget
	errSyntax   error
	errNotFound error
	plan        expandPlan
}

func (e *segmentExpander) run(ctx context.Context) ([]string, error) {
	frontier := []string{e.plan.baseDir}
	for level, seg := range e.plan.tailSegs {
		isLast := level == len(e.plan.tailSegs)-1
		next, err := e.expandLevel(ctx, frontier, seg, level == 0, isLast)
		if err != nil {
			return nil, err
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	slices.Sort(frontier)
	frontier = slices.Compact(frontier)
	if len(frontier) == 0 {
		return nil, i18n.EF(e.errNotFound, i18n.KeySFTPGlobNoMatch, i18n.BoundStr("pattern", e.rawPattern))
	}
	return frontier, nil
}

func (e *segmentExpander) expandLevel(
	ctx context.Context,
	frontier []string,
	seg sftpparse.ParsedToken,
	isFirst, isLast bool,
) ([]string, error) {
	maxMatches, _, maxDirs := e.budget.limits()
	isMeta := seg.HasWild()
	litName := seg.Literal()
	compiled := ""
	if isMeta {
		compiled = CompileSegmentMatchPattern(seg)
	}
	var next []string
	for _, dir := range frontier {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.budget.Dirs >= maxDirs {
			return nil, i18n.EF(e.errSyntax, i18n.KeySFTPGlobDirLimitExceeded,
				i18n.BoundStr("pattern", e.rawPattern),
				i18n.Int("max", maxDirs),
			)
		}
		e.budget.Dirs++
		entries, err := e.lister(ctx, dir)
		if err != nil {
			if err := e.handleListErr(ctx, err, isFirst); err != nil {
				return nil, err
			}
			continue
		}
		matched, err := e.matchDirEntries(dir, entries, litName, compiled, isMeta, isLast, maxMatches)
		if err != nil {
			return nil, err
		}
		next = append(next, matched...)
	}
	return next, nil
}

func (e *segmentExpander) handleListErr(ctx context.Context, err error, isFirst bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if isFirst {
		return err
	}
	if errors.Is(err, e.errNotFound) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (e *segmentExpander) matchDirEntries(
	dir string,
	entries []Entry,
	litName, compiled string,
	isMeta, isLast bool,
	maxMatches int,
) ([]string, error) {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int { return cmp.Compare(a.Name, b.Name) })
	var out []string
	for _, entry := range sorted {
		ok, err := matchSegmentEntry(entry, litName, compiled, isMeta, isLast, e.plan.dirOnly)
		if err != nil {
			return nil, i18n.WrapS(e.errSyntax, err, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", e.rawPattern))
		}
		if !ok {
			continue
		}
		if isLast {
			if e.budget.Matches >= maxMatches {
				return nil, i18n.EF(e.errSyntax, i18n.KeySFTPGlobLimitExceeded,
					i18n.BoundStr("pattern", e.rawPattern),
					i18n.Int("max", maxMatches),
				)
			}
			e.budget.Matches++
		}
		out = append(out, joinGlobPath(dir, entry.Name))
	}
	return out, nil
}

func matchSegmentEntry(entry Entry, litName, compiled string, isMeta, isLast, dirOnly bool) (bool, error) {
	if (!isLast || dirOnly) && !entry.IsDir {
		return false, nil
	}
	if !isMeta {
		return entry.Name == litName, nil
	}
	if strings.HasPrefix(entry.Name, ".") && !strings.HasPrefix(litName, ".") {
		return false, nil
	}
	return path.Match(compiled, entry.Name)
}

func splitRootPrefixRunes(runes []rune, allowBackslash bool) (prefix string, restStart int) {
	if len(runes) > 0 && runes[0] == '/' {
		i := 0
		for i < len(runes) && runes[i] == '/' {
			i++
		}
		return "/", i
	}
	if allowBackslash && len(runes) >= 3 && isASCIIAlphaRune(runes[0]) && runes[1] == ':' && runes[2] == '/' {
		i := 3
		for i < len(runes) && runes[i] == '/' {
			i++
		}
		return string(runes[:3]), i
	}
	return "", 0
}

func sliceWildMask(wild []bool, start, end int) []bool {
	if len(wild) == 0 || start >= end || start >= len(wild) {
		return nil
	}
	return wild[start:min(end, len(wild))]
}

func splitCleanSegmentTokens(runes []rune, wild []bool) []sftpparse.ParsedToken {
	var out []sftpparse.ParsedToken
	start := 0
	for i := 0; i <= len(runes); i++ {
		if i < len(runes) && runes[i] != '/' {
			continue
		}
		if i > start {
			seg := string(runes[start:i])
			if seg != "." {
				out = append(out, sftpparse.NewToken(seg, sliceWildMask(wild, start, i)))
			}
		}
		start = i + 1
	}
	return out
}

func findFirstMetaSegment(segs []sftpparse.ParsedToken) int {
	for i, seg := range segs {
		if seg.HasWild() {
			return i
		}
	}
	return -1
}

func validatePatternSegments(segs []sftpparse.ParsedToken, rawPattern string, errSyntax error) error {
	for _, seg := range segs {
		if !seg.HasWild() {
			continue
		}
		if _, err := path.Match(CompileSegmentMatchPattern(seg), ""); err != nil {
			return i18n.WrapS(errSyntax, err, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
		}
	}
	return nil
}

func buildBaseDir(rootPrefix string, prefixSegs []sftpparse.ParsedToken) string {
	if len(prefixSegs) == 0 {
		return rootPrefix
	}
	clean := make([]string, len(prefixSegs))
	for i, s := range prefixSegs {
		clean[i] = s.Literal()
	}
	return rootPrefix + strings.Join(clean, "/")
}

func joinGlobPath(dir, name string) string {
	if dir == "" {
		return name
	}
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

func isASCIIAlphaRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}
