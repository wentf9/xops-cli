package lineedit

import (
	"context"
	"slices"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (st *editState) dispatchEvent(ctx context.Context, ev Event, tc *termChannel, sz termSize) (Result, bool, error) {
	if ev.Kind == EventPasteStart {
		if !st.search.Active {
			st.closeCompletionUI()
		}
		st.session.startPaste()
		return Result{}, false, nil
	}
	if ev.Kind == EventPasteEnd {
		return st.finishPaste(tc, sz)
	}
	if st.session.inPaste {
		st.handlePasteEvent(ev)
		return Result{}, false, nil
	}
	if st.search.Active {
		return st.handleSearchEvent(ctx, ev, tc, sz)
	}
	if st.menu.Active {
		return st.handleMenuEvent(ctx, ev, tc, sz)
	}
	return st.handleNormalEvent(ctx, ev, tc, sz)
}

func (st *editState) handlePasteEvent(ev Event) {
	if st.session.pasteExceed {
		return
	}
	r, ok := decodePasteRune(ev, st.search.Active || st.confirmMode)
	if !ok {
		return
	}
	rLen := utf8.RuneLen(r)
	if rLen < 0 {
		return
	}
	st.session.pasteBytes += rLen
	if st.session.pasteBytes > st.maxPasteBytes {
		st.session.pasteExceed = true
		return
	}
	if st.search.Active {
		st.search.AppendQueryRune(r, st.maxLineBytes)
		return
	}
	st.resetHistoryBrowse()
	st.insertRune(r)
}

func decodePasteRune(ev Event, stripLineBreak bool) (rune, bool) {
	switch ev.Kind {
	case EventEnter, EventCtrlJ, EventTab:
		if stripLineBreak {
			return 0, false
		}
		return ' ', true
	case EventRune:
		if isUnsafeDisplayRune(ev.Rune) {
			return 0, false
		}
		return ev.Rune, true
	default:
		return 0, false
	}
}

func (st *editState) finishPaste(tc *termChannel, sz termSize) (Result, bool, error) {
	exceeded := st.session.pasteExceed
	st.session.resetPaste()
	if exceeded {
		tc.write(buildTranscriptSeq(&st.rs, st.prompt, st.buf, "", st.style, st.confirmMode))
		return Result{}, true, i18n.EF(st.errSyntax, i18n.KeySFTPPasteTooLarge, i18n.Int("max", st.maxPasteBytes))
	}
	if st.search.Active {
		st.search.Refresh(st.historyLines())
		st.rs.viewOffset = 0
	}
	st.redraw(tc, sz)
	return Result{}, false, nil
}

func (st *editState) handleNormalEvent(ctx context.Context, ev Event, tc *termChannel, sz termSize) (Result, bool, error) {
	switch ev.Kind {
	case EventEnter, EventCtrlJ:
		st.closeCompletionUI()
		tc.write(buildTranscriptSeq(&st.rs, st.prompt, st.buf, "", st.style, st.confirmMode))
		return Result{Line: string(st.buf)}, true, nil
	case EventCtrlC:
		st.closeCompletionUI()
		tc.write(buildTranscriptSeq(&st.rs, st.prompt, st.buf, "^C", st.style, st.confirmMode))
		return Result{Interrupted: true}, true, nil
	case EventCtrlD:
		if len(st.buf) == 0 {
			st.closeCompletionUI()
			tc.write(buildTranscriptSeq(&st.rs, st.prompt, nil, "", st.style, st.confirmMode))
			return Result{EOF: true}, true, nil
		}
		st.compStatus = ""
		st.resetHistoryBrowse()
		st.deleteAtCursor()
	case EventCtrlL:
		if !st.confirmMode {
			st.rs.prevRenderedLines = 0
			st.rs.prevCursorRow = 0
			tc.write(clearScreenAndHome)
		}
	case EventCtrlR, EventCtrlS:
		if !st.confirmMode {
			st.enterSearchMode()
		}
	case EventTab:
		if !st.confirmMode {
			st.triggerTabComplete(ctx, tc, sz)
			return Result{}, false, nil
		}
	case EventEscape, EventCtrlG:
		st.closeCompletionUI()
	case EventRune:
		st.compStatus = ""
		if !isUnsafeDisplayRune(ev.Rune) {
			st.resetHistoryBrowse()
			st.insertRune(ev.Rune)
		}
	default:
		st.compStatus = ""
		st.applyMotionOrEdit(ev.Kind, tc)
	}
	st.redraw(tc, sz)
	return Result{}, false, nil
}

func (st *editState) applyMotionOrEdit(kind EventKind, tc *termChannel) {
	switch kind {
	case EventLeft, EventCtrlB:
		st.cursor = PrevCluster(st.buf, st.cursor)
	case EventRight, EventCtrlF:
		st.cursor = NextCluster(st.buf, st.cursor)
	case EventHome, EventCtrlA:
		st.cursor = 0
	case EventEnd, EventCtrlE:
		st.cursor = len(st.buf)
	case EventWordLeft:
		st.cursor = findPrevWord(st.buf, st.cursor)
	case EventWordRight:
		st.cursor = findNextWord(st.buf, st.cursor)
	case EventBackspace:
		st.resetHistoryBrowse()
		st.backspaceCluster()
	case EventDelete:
		st.resetHistoryBrowse()
		st.deleteAtCursor()
	case EventCtrlU:
		st.resetHistoryBrowse()
		st.deleteRange(0, st.cursor)
		st.cursor = 0
	case EventCtrlK:
		st.resetHistoryBrowse()
		st.deleteRange(st.cursor, len(st.buf))
	case EventCtrlW, EventAltBackspace:
		st.resetHistoryBrowse()
		start := findPrevWord(st.buf, st.cursor)
		st.deleteRange(start, st.cursor)
		st.cursor = start
	case EventAltD:
		st.resetHistoryBrowse()
		end := findNextWord(st.buf, st.cursor)
		st.deleteRange(st.cursor, end)
	case EventUp, EventCtrlP:
		if !st.confirmMode {
			st.historyPrev(tc)
		}
	case EventDown, EventCtrlN:
		if !st.confirmMode {
			st.historyNext(tc)
		}
	}
}

func (st *editState) insertRune(r rune) {
	rLen := utf8.RuneLen(r)
	if rLen < 0 || st.bufBytes+rLen > st.maxLineBytes {
		return
	}
	cur := termkit.AlignClusterStart(st.buf, st.cursor)
	st.buf = slices.Insert(st.buf, cur, r)
	st.bufBytes += rLen
	st.cursor = termkit.AlignClusterAfterInsert(st.buf, cur+1)
}

func (st *editState) backspaceCluster() {
	if st.cursor <= 0 {
		return
	}
	prev := PrevCluster(st.buf, st.cursor)
	st.deleteRange(prev, st.cursor)
	st.cursor = prev
}

func (st *editState) deleteAtCursor() {
	if st.cursor >= len(st.buf) {
		return
	}
	next := NextCluster(st.buf, st.cursor)
	st.deleteRange(st.cursor, next)
}

func (st *editState) resetHistoryBrowse() {
	st.histBrowsing = false
	st.histPrefix = ""
	if st.hist != nil {
		st.histIdx = st.hist.Len()
		return
	}
	st.histIdx = 0
}

func (st *editState) historyPrev(tc *termChannel) {
	if st.hist == nil || st.hist.Len() == 0 {
		return
	}
	prefix := st.histPrefix
	startIdx := st.histIdx - 1
	if !st.histBrowsing {
		prefix = string(st.buf)
		startIdx = st.hist.Len() - 1
	}
	if startIdx < 0 {
		st.ringBell(tc)
		return
	}
	idx, entry, ok := st.hist.SearchPrefixReverse(prefix, startIdx)
	if !ok {
		st.ringBell(tc)
		return
	}
	if !st.histBrowsing {
		st.histBrowsing = true
		st.histPrefix = prefix
		st.savedDraft = slices.Clone(st.buf)
	}
	st.histIdx = idx
	st.setSanitizedLine(entry)
}

func (st *editState) historyNext(_ *termChannel) {
	if st.hist == nil || !st.histBrowsing {
		return
	}
	idx, entry, ok := st.hist.SearchPrefixForward(st.histPrefix, st.histIdx+1)
	if !ok {
		draft := slices.Clone(st.savedDraft)
		st.resetHistoryBrowse()
		st.setBuf(draft, len(draft))
		return
	}
	st.histIdx = idx
	st.setSanitizedLine(entry)
}
