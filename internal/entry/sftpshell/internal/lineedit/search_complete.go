package lineedit

import (
	"context"
	"io"
	"slices"
	"unicode"
	"unicode/utf8"
)

func (st *editState) enterSearchMode() {
	st.searchMode = true
	st.searchSaved = slices.Clone(st.buf)
	st.searchQuery = nil
	if st.hist != nil {
		st.searchIdx = st.hist.Len() - 1
	} else {
		st.searchIdx = -1
	}
	st.updateSearch(st.searchIdx)
}

func (st *editState) updateSearch(startIdx int) {
	if st.hist == nil || startIdx < 0 {
		st.searchFound = false
		st.searchMatch = ""
		return
	}
	idx, line, ok := st.hist.SearchReverse(string(st.searchQuery), startIdx)
	if !ok {
		st.searchFound = false
		return
	}
	st.searchFound = true
	st.searchIdx = idx
	st.searchMatch = line
}

func (st *editState) handleSearchEvent(
	ctx context.Context,
	ev Event,
	//xops:borrowed
	term TermHandle,
) (Result, bool, error) {
	switch ev.Kind {
	case EventCtrlC, EventCtrlG, EventEscape:
		st.searchMode = false
		st.setBuf(slices.Clone(st.searchSaved), len(st.searchSaved))
		st.redraw(term)
		return Result{}, false, nil
	case EventCtrlR:
		if st.searchFound && st.searchIdx > 0 {
			st.updateSearch(st.searchIdx - 1)
		}
		st.redraw(term)
		return Result{}, false, nil
	case EventBackspace:
		if len(st.searchQuery) > 0 {
			st.searchQuery = st.searchQuery[:PrevCluster(st.searchQuery, len(st.searchQuery))]
			if st.hist != nil {
				st.updateSearch(st.hist.Len() - 1)
			}
		}
		st.redraw(term)
		return Result{}, false, nil
	case EventEnter:
		st.acceptSearchMatch()
		finishLineOutput(term, &st.rs, st.prompt, st.buf)
		return Result{Line: string(st.buf)}, true, nil
	case EventRune:
		if !isUnsafeDisplayRune(ev.Rune) {
			st.searchQuery = append(st.searchQuery, ev.Rune)
			if st.hist != nil {
				st.updateSearch(st.hist.Len() - 1)
			}
		}
		st.redraw(term)
		return Result{}, false, nil
	default:
		st.acceptSearchMatch()
		return st.handleNormalEvent(ctx, ev, term)
	}
}

func (st *editState) acceptSearchMatch() {
	st.searchMode = false
	if st.searchFound {
		st.setSanitizedLine(st.searchMatch)
	}
}

type tabCompleteAction struct {
	needRemoteDir string
	needFetch     bool
}

func (st *editState) handleTabComplete(
	ctx context.Context,
	//xops:borrowed
	term TermHandle,
) tabCompleteAction {
	if st.completeFn == nil {
		_, _ = io.WriteString(term, bellSeq)
		return tabCompleteAction{}
	}
	res := st.completeFn(ctx, st.buf, st.cursor)
	if res.HasNeedRemoteDir {
		return tabCompleteAction{needRemoteDir: res.NeedRemoteDir, needFetch: true}
	}
	if len(res.Candidates) == 0 {
		_, _ = io.WriteString(term, bellSeq)
		return tabCompleteAction{}
	}
	if res.ReplaceStart < 0 || res.ReplaceEnd > len(st.buf) || res.ReplaceStart > res.ReplaceEnd {
		return tabCompleteAction{}
	}
	replacement := []rune(SanitizeDisplay(res.Replacement))
	if res.AppendSpace {
		replacement = append(replacement, ' ')
	}
	current := st.buf[res.ReplaceStart:res.ReplaceEnd]
	if !slices.Equal(current, replacement) {
		newBytes := st.bufBytes - runesUTF8Len(current) + runesUTF8Len(replacement)
		if newBytes > st.maxLineBytes {
			_, _ = io.WriteString(term, bellSeq)
			return tabCompleteAction{}
		}
		updated := make([]rune, 0, len(st.buf)-(res.ReplaceEnd-res.ReplaceStart)+len(replacement))
		updated = append(updated, st.buf[:res.ReplaceStart]...)
		updated = append(updated, replacement...)
		updated = append(updated, st.buf[res.ReplaceEnd:]...)
		st.buf = updated
		st.bufBytes = newBytes
		st.cursor = res.ReplaceStart + len(replacement)
		if res.SingleExact {
			return tabCompleteAction{}
		}
	}
	if len(res.Candidates) > 1 {
		renderCandidates(term, &st.rs, res.Candidates)
	}
	return tabCompleteAction{}
}

func (st *editState) setBuf(runes []rune, cursor int) {
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}
	st.buf = runes
	st.bufBytes = runesUTF8Len(runes)
	st.cursor = cursor
}

func (st *editState) setSanitizedLine(raw string) {
	clean := []rune(SanitizeDisplay(raw))
	out := make([]rune, 0, len(clean))
	total := 0
	for _, r := range clean {
		rLen := utf8.RuneLen(r)
		if rLen < 0 || total+rLen > st.maxLineBytes {
			break
		}
		out = append(out, r)
		total += rLen
	}
	st.buf = out
	st.bufBytes = total
	st.cursor = len(out)
}

func (st *editState) deleteRange(start, end int) {
	if start < 0 {
		start = 0
	}
	if end > len(st.buf) {
		end = len(st.buf)
	}
	if start >= end {
		return
	}
	st.bufBytes -= runesUTF8Len(st.buf[start:end])
	if st.bufBytes < 0 {
		st.bufBytes = 0
	}
	st.buf = slices.Delete(st.buf, start, end)
}

func runesUTF8Len(rs []rune) int {
	total := 0
	for _, r := range rs {
		if n := utf8.RuneLen(r); n > 0 {
			total += n
		}
	}
	return total
}

func findPrevWord(buf []rune, pos int) int {
	if pos > len(buf) {
		pos = len(buf)
	}
	for pos > 0 && unicode.IsSpace(buf[pos-1]) {
		pos = PrevCluster(buf, pos)
	}
	for pos > 0 && !unicode.IsSpace(buf[pos-1]) {
		pos = PrevCluster(buf, pos)
	}
	return pos
}

func findNextWord(buf []rune, pos int) int {
	n := len(buf)
	for pos < n && unicode.IsSpace(buf[pos]) {
		pos = NextCluster(buf, pos)
	}
	for pos < n && !unicode.IsSpace(buf[pos]) {
		pos = NextCluster(buf, pos)
	}
	return pos
}
