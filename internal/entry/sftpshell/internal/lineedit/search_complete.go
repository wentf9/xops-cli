package lineedit

import (
	"context"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (st *editState) historyLines() []string {
	if st.hist == nil {
		return nil
	}
	return st.hist.Lines()
}

func (st *editState) enterSearchMode() {
	st.closeCompletionUI()
	st.resetHistoryBrowse()
	st.rs.viewOffset = 0
	st.search.Open(st.historyLines(), st.buf, st.cursor)
}

func (st *editState) handleSearchEvent(ctx context.Context, ev Event, tc *termChannel, sz termSize) (Result, bool, error) {
	switch ev.Kind {
	case EventCtrlG, EventCtrlC:
		draft, cur := st.search.RestoreDraft()
		st.search.Close()
		st.rs.viewOffset = 0
		st.setBuf(draft, cur)
	case EventEnter, EventCtrlJ, EventEscape:
		st.acceptSearchMatch()
	case EventCtrlL:
		st.rs.prevRenderedLines = 0
		st.rs.prevCursorRow = 0
		tc.write(clearScreenAndHome)
	default:
		if !st.handleSearchNavOrEdit(ev, tc, sz) {
			st.acceptSearchMatch()
			return st.handleNormalEvent(ctx, ev, tc, sz)
		}
	}
	st.redraw(tc, sz)
	return Result{}, false, nil
}

func (st *editState) handleSearchNavOrEdit(ev Event, tc *termChannel, sz termSize) bool {
	switch ev.Kind {
	case EventCtrlR, EventDown, EventCtrlN:
		if !st.search.StepOlder() && st.search.Found() {
			st.ringBell(tc)
		}
	case EventCtrlS, EventUp, EventCtrlP:
		if !st.search.StepNewer() && st.search.Found() {
			st.ringBell(tc)
		}
	case EventTab:
		st.search.CycleNext()
	case EventShiftTab:
		st.search.CyclePrev()
	case EventPageDown:
		st.search.PageDown(st.menuAvailRows(sz))
	case EventPageUp:
		st.search.PageUp(st.menuAvailRows(sz))
	case EventBackspace:
		st.search.Backspace(st.historyLines())
	case EventCtrlW, EventAltBackspace:
		st.search.DeletePrevWord(st.historyLines())
	case EventCtrlU:
		st.search.ClearQuery(st.historyLines())
	case EventCtrlD, EventDelete:
	case EventRune:
		st.search.AppendRune(st.historyLines(), ev.Rune, st.maxLineBytes)
	default:
		return false
	}
	st.rs.viewOffset = 0
	return true
}

func (st *editState) acceptSearchMatch() {
	cand, ok := st.search.Current()
	st.search.Close()
	st.rs.viewOffset = 0
	st.resetHistoryBrowse()
	if ok {
		st.setSanitizedLine(cand.Text)
	}
}

func (st *editState) searchDisplayLine() []rune {
	if cand, ok := st.search.Current(); ok {
		return []rune(cand.Text)
	}
	return nil
}

func (st *editState) searchRenderStrings() histSearchRenderStrings {
	query := SanitizeDisplay(string(st.search.Query))
	matchCount := ""
	if st.search.Found() {
		matchCount = st.tr(
			i18n.KeySFTPLineEditHistoryMatchCount,
			i18n.Int("selected", st.search.Selected+1),
			i18n.Int("total", len(st.search.Matches)),
		)
	}
	return histSearchRenderStrings{
		PromptEmpty:     st.tr(i18n.KeySFTPLineEditHistorySearch, i18n.BoundStr("query", "")),
		PromptWithQuery: st.tr(i18n.KeySFTPLineEditHistorySearch, i18n.BoundStr("query", query)),
		MatchCount:      matchCount,
		NoMatch:         st.tr(i18n.KeySFTPLineEditHistoryNoMatch),
		EmptyHistory:    st.tr(i18n.KeySFTPLineEditHistoryEmpty),
		Footer:          st.formatHistoryFooter,
	}
}

func (st *editState) formatHistoryFooter(page, totalPages, count int) (full, medium, compact string) {
	p := i18n.Int("page", page)
	tp := i18n.Int("totalPages", totalPages)
	c := i18n.Int("count", count)
	return st.tr(i18n.KeySFTPLineEditHistoryFooter, p, tp, c),
		st.tr(i18n.KeySFTPLineEditPageFooter, p, tp, c),
		st.tr(i18n.KeySFTPLineEditPageFooterCompact, p, tp, c)
}

func (st *editState) handleMenuEvent(ctx context.Context, ev Event, tc *termChannel, sz termSize) (Result, bool, error) {
	switch ev.Kind {
	case EventTab:
		st.menu.StepForward()
	case EventShiftTab:
		st.menu.StepBackward()
	case EventPageDown:
		st.menu.PageDown(normalizeCols(sz.cols), st.menuAvailRows(sz))
	case EventPageUp:
		st.menu.PageUp(normalizeCols(sz.cols), st.menuAvailRows(sz))
	case EventEnter, EventCtrlJ:
		st.confirmSelectedMenuItem(tc)
		st.menu.Close()
		st.redraw(tc, sz)
		return Result{}, false, nil
	case EventEscape:
		origBuf, origCursor, hasOrig := st.menu.RestoreSnapshot()
		st.menu.Close()
		if hasOrig {
			st.setBuf(origBuf, origCursor)
		}
		st.redraw(tc, sz)
		return Result{}, false, nil
	default:
		st.menu.Close()
		return st.handleNormalEvent(ctx, ev, tc, sz)
	}
	st.previewSelectedMenuItem(tc)
	st.redraw(tc, sz)
	return Result{}, false, nil
}

func (st *editState) previewSelectedMenuItem(tc *termChannel) {
	item, ok := st.menu.CurrentItem()
	if !ok {
		return
	}
	st.applyMenuReplacement(tc, item, false)
}

func (st *editState) confirmSelectedMenuItem(tc *termChannel) {
	item, ok := st.menu.CurrentItem()
	if !ok {
		return
	}
	st.applyMenuReplacement(tc, item, !item.IsDir)
}

func (st *editState) applyMenuReplacement(tc *termChannel, item complete.Candidate, appendSpace bool) {
	start, end := st.menu.ReplaceStart, st.menu.ReplaceEnd
	if start < 0 || end > len(st.buf) || start > end {
		return
	}
	rep := buildReplacementRunes(item.Replacement, st.buf, end, appendSpace)
	if !st.replaceRange(start, end, rep) {
		st.ringBell(tc)
		return
	}
	st.menu.ReplaceEnd = start + len(rep)
}

func buildReplacementRunes(raw string, buf []rune, end int, appendSpace bool) []rune {
	rep := []rune(SanitizeDisplay(raw))
	if appendSpace && (end >= len(buf) || buf[end] != ' ') {
		rep = append(rep, ' ')
	}
	return rep
}

func (st *editState) triggerTabComplete(ctx context.Context, tc *termChannel, sz termSize) {
	if st.compWorker != nil {
		st.compStatus = ""
		st.compLoading, st.compLoadingShown = true, false
		st.compReqID = st.compWorker.Request(complete.WorkerRequest{Runes: st.buf, Cursor: st.cursor})
		return
	}
	if st.completeFn == nil {
		st.ringBell(tc)
		return
	}
	res := st.completeFn(ctx, st.buf, st.cursor)
	st.applyCompletionResult(tc, res)
	st.redraw(tc, sz)
}

func (st *editState) applyWorkerMessage(tc *termChannel, msg complete.WorkerResult) bool {
	if msg.ReqID != st.compReqID {
		return false
	}
	switch msg.Status {
	case complete.StatusLoading:
		if st.compLoadingShown {
			return false
		}
		st.compLoading, st.compLoadingShown = true, true
		return true
	case complete.StatusReady:
		st.compLoading, st.compLoadingShown = false, false
		st.applyCompletionResult(tc, msg.Result)
		return true
	case complete.StatusEmpty:
		st.compLoading, st.compLoadingShown = false, false
		st.menu.Close()
		st.compStatus = st.tr(i18n.KeySFTPLineEditNoCompletions)
		return true
	case complete.StatusError:
		st.compLoading, st.compLoadingShown = false, false
		st.menu.Close()
		st.compStatus = st.formatCompleteError(msg.Err)
		return true
	default:
		return false
	}
}

func (st *editState) applyCompletionResult(tc *termChannel, res complete.Result) {
	if res.Err != nil {
		st.menu.Close()
		st.compStatus = st.formatCompleteError(res.Err)
		return
	}
	if len(res.Candidates) == 0 {
		st.menu.Close()
		st.compStatus = st.tr(i18n.KeySFTPLineEditNoCompletions)
		st.ringBell(tc)
		return
	}
	if res.ReplaceStart < 0 || res.ReplaceEnd > len(st.buf) || res.ReplaceStart > res.ReplaceEnd {
		return
	}
	st.compStatus = ""
	if res.SingleExact || len(res.Candidates) == 1 {
		st.menu.Close()
		rep := buildReplacementRunes(res.Replacement, st.buf, res.ReplaceEnd, res.AppendSpace)
		if !st.replaceRange(res.ReplaceStart, res.ReplaceEnd, rep) {
			st.ringBell(tc)
		}
		return
	}
	appliedEnd := res.ReplaceEnd
	lcp := []rune(SanitizeDisplay(res.Replacement))
	if len(lcp) > 0 && !slices.Equal(st.buf[res.ReplaceStart:res.ReplaceEnd], lcp) {
		if st.replaceRange(res.ReplaceStart, res.ReplaceEnd, lcp) {
			appliedEnd = res.ReplaceStart + len(lcp)
		}
	}
	st.menu.Open(res, appliedEnd, st.buf, st.cursor)
}

func (st *editState) ringBell(tc *termChannel) {
	if !st.suppressOutput {
		tc.write(bellSeq)
	}
}

func (st *editState) cancelCompletion() {
	if st.compWorker != nil && st.compLoading {
		st.compWorker.CancelCurrent()
	}
	st.compLoading = false
	st.compLoadingShown = false
	st.compReqID = 0
}

func (st *editState) closeCompletionUI() {
	st.cancelCompletion()
	st.menu.Close()
	st.compStatus = ""
}

func (st *editState) replaceRange(start, end int, rep []rune) bool {
	current := st.buf[start:end]
	newBytes := st.bufBytes - runesUTF8Len(current) + runesUTF8Len(rep)
	if newBytes > st.maxLineBytes {
		return false
	}
	updated := make([]rune, 0, len(st.buf)-(end-start)+len(rep))
	updated = append(updated, st.buf[:start]...)
	updated = append(updated, rep...)
	updated = append(updated, st.buf[end:]...)
	st.buf = updated
	st.bufBytes = newBytes
	st.cursor = start + len(rep)
	st.resetHistoryBrowse()
	return true
}

func (st *editState) formatCompleteError(err error) string {
	raw := ""
	if err != nil {
		if loc := st.localizer(); loc != nil {
			raw = loc.RenderError(err)
		} else {
			raw = err.Error()
		}
	}
	clean := strings.TrimSpace(SanitizeDisplay(raw))
	return st.tr(i18n.KeySFTPLineEditCompleteFailed, i18n.BoundStr("reason", clean))
}

func (st *editState) formatPageFooter(page, totalPages, count int, compact bool) string {
	key := i18n.KeySFTPLineEditPageFooter
	if compact {
		key = i18n.KeySFTPLineEditPageFooterCompact
	}
	return st.tr(key, i18n.Int("page", page), i18n.Int("totalPages", totalPages), i18n.Int("count", count))
}

func (st *editState) tr(id domi18n.MessageID, params ...domi18n.Param) string {
	loc := st.localizer()
	if loc == nil {
		return string(id)
	}
	return loc.T(id, params...)
}

func (st *editState) localizer() *i18n.Localizer {
	if st.loc != nil && st.loc.IsValid() {
		return st.loc
	}
	def, err := i18n.DefaultLocalizer()
	if err != nil {
		return nil
	}
	st.loc = def
	return def
}

func (st *editState) setBuf(runes []rune, cursor int) {
	st.buf = runes
	st.bufBytes = runesUTF8Len(runes)
	st.cursor = clampIndex(cursor, len(runes))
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
	start = clampIndex(start, len(st.buf))
	end = clampIndex(end, len(st.buf))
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
