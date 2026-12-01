package lineedit

import (
	"context"
	"errors"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMaxLineBytes  = 1 << 20  // 1 MiB 单行硬上限
	defaultMaxPasteBytes = 64 << 10 // 64 KiB 括号粘贴硬上限
)

// TermHandle 镜像 sftpshell.RawTermHandle，为单次 ReadLine 提供作用域内裸终端读写与窗口尺寸查询。
type TermHandle interface {
	io.Reader
	io.Writer
	Size() (cols, rows int, ok bool)
	ResizeEvents() <-chan struct{}
}

// CompleteFunc 定义 Tab 补全回调签名。
type CompleteFunc func(ctx context.Context, runes []rune, cursor int) complete.Result

// Config 定义单行交互式行编辑器的只读运行配置。
type Config struct {
	Prompt            string
	MaxLineBytes      int
	MaxPasteBytes     int
	History           *history.Ring
	Complete          CompleteFunc
	ErrSyntax         error
	InitialBuf        []rune // 从 cooked 模式补全预取返回后恢复的行缓冲
	InitialCursor     int    // 从 cooked 模式补全预取返回后恢复的光标位置
	TriggerTabOnStart bool   // 恢复后立即基于已填充缓存触发一次 Tab 补全
}

// Result 描述单次 ReadLine 的确定性返回结果。
type Result struct {
	Line             string
	EOF              bool
	Interrupted      bool
	NeedRemoteDir    string // Tab 补全命中未缓存远端目录时退场 raw 模式交由 cooked 模式预取
	HasNeedRemoteDir bool
	PendingBuf       []rune
	PendingCursor    int
}

type editState struct {
	prompt        string
	maxLineBytes  int
	maxPasteBytes int
	hist          *history.Ring
	completeFn    CompleteFunc
	errSyntax     error

	buf         []rune
	bufBytes    int
	cursor      int
	histIdx     int
	savedDraft  []rune
	inPaste     bool
	pasteBytes  int
	pasteExceed bool

	searchMode  bool
	searchQuery []rune
	searchIdx   int
	searchMatch string
	searchFound bool
	searchSaved []rune

	rs renderState
}

// ReadLine 在单次 RawTerminal.WithRaw 同步作用域内读取并编辑一整行交互命令：
//   - 严守 linearlease：绝不将借用句柄 term 存入结构体字段、闭包或并发协程，先提取 resizeCh := term.ResizeEvents()；
//   - 入口开启 Bracketed Paste（\x1b[?2004h），退出前无条件恢复（\x1b[?2004l）；
//   - 括号粘贴强制执行字节上限与换行安全折叠（粘贴内容中的 \r/\n 绝不自动提交执行命令）；
//   - 动态提示符经 SanitizeDisplay 清洗，阻断不可信远端路径注入 ANSI/Bidi 序列。
func ReadLine(
	ctx context.Context,
	cfg Config,
	//xops:borrowed
	term TermHandle,
) (Result, error) {
	if ctx == nil {
		return Result{}, i18n.E(i18n.KeySFTPNilContext)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// 先提取窗口缩放信号通道，确保不经结构体或后台协程引用借用句柄 term。
	resizeCh := term.ResizeEvents()
	st := newEditState(cfg)
	writeBracketPasteToggle(term, true)
	defer writeBracketPasteToggle(term, false)

	if cfg.TriggerTabOnStart {
		if act := st.handleTabComplete(ctx, term); act.needFetch {
			clearLineForCookedHandoff(term, &st.rs)
			return Result{
				NeedRemoteDir:    act.needRemoteDir,
				HasNeedRemoteDir: true,
				PendingBuf:       slices.Clone(st.buf),
				PendingCursor:    st.cursor,
			}, nil
		}
	}
	renderPromptAndBuffer(term, &st.rs, st.prompt, st.buf, st.cursor)
	return runEditLoop(ctx, st, resizeCh, term)
}

func newEditState(cfg Config) *editState {
	maxLine := cfg.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	maxPaste := cfg.MaxPasteBytes
	if maxPaste <= 0 {
		maxPaste = defaultMaxPasteBytes
	}
	histIdx := 0
	if cfg.History != nil {
		histIdx = cfg.History.Len()
	}
	st := &editState{
		prompt:        SanitizeDisplay(cfg.Prompt),
		maxLineBytes:  maxLine,
		maxPasteBytes: maxPaste,
		hist:          cfg.History,
		completeFn:    cfg.Complete,
		errSyntax:     cfg.ErrSyntax,
		histIdx:       histIdx,
	}
	if len(cfg.InitialBuf) > 0 {
		st.setBuf(slices.Clone(cfg.InitialBuf), cfg.InitialCursor)
	}
	return st
}

func runEditLoop(
	ctx context.Context,
	st *editState,
	resizeCh <-chan struct{},
	//xops:borrowed
	term TermHandle,
) (Result, error) {
	var parser VTParser
	var one [1]byte
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		drainResizeAndRedraw(resizeCh, st, term)

		n, rErr := term.Read(one[:])
		if n > 0 {
			events := parser.Feed(one[:n])
			res, done, err := handleEvents(ctx, st, events, term)
			if done || err != nil {
				return res, err
			}
		}
		if rErr != nil {
			return handleReadErr(ctx, st, &parser, rErr, term)
		}
	}
}

func handleReadErr(
	ctx context.Context,
	st *editState,
	parser *VTParser,
	rErr error,
	//xops:borrowed
	term TermHandle,
) (Result, error) {
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if errors.Is(rErr, io.EOF) {
		if tail := parser.Flush(); len(tail) > 0 {
			res, done, err := handleEvents(ctx, st, tail, term)
			if done || err != nil {
				return res, err
			}
		}
		if st.pasteExceed {
			st.inPaste = false
			st.pasteExceed = false
			_, _ = io.WriteString(term, carriageNewline)
			st.rs.cursorRow = 0
			return Result{}, i18n.EF(st.errSyntax, i18n.KeySFTPPasteTooLarge, i18n.Int("max", st.maxPasteBytes))
		}
		if st.inPaste {
			// 未闭合括号粘贴遇到 EOF 一律失败关闭，严禁将截断的半成品粘贴内容提交执行。
			st.inPaste = false
			return Result{EOF: true}, nil
		}
		if len(st.buf) > 0 {
			finishLineOutput(term, &st.rs, st.prompt, st.buf)
			return Result{Line: string(st.buf), EOF: true}, nil
		}
		return Result{EOF: true}, nil
	}
	return Result{}, rErr
}

func drainResizeAndRedraw(
	resizeCh <-chan struct{},
	st *editState,
	//xops:borrowed
	term TermHandle,
) {
	if resizeCh == nil {
		return
	}
	resized := false
	for {
		select {
		case _, ok := <-resizeCh:
			if !ok {
				return
			}
			resized = true
		default:
			if resized {
				st.redraw(term)
			}
			return
		}
	}
}

func handleEvents(
	ctx context.Context,
	st *editState,
	events []Event,
	//xops:borrowed
	term TermHandle,
) (Result, bool, error) {
	for _, ev := range events {
		res, done, err := st.dispatchEvent(ctx, ev, term)
		if done || err != nil {
			return res, done, err
		}
	}
	return Result{}, false, nil
}

func (st *editState) redraw(
	//xops:borrowed
	term TermHandle,
) {
	if st.searchMode {
		renderSearchPrompt(term, &st.rs, st.searchQuery, st.searchMatch, st.searchFound)
		return
	}
	renderPromptAndBuffer(term, &st.rs, st.prompt, st.buf, st.cursor)
}

func (st *editState) dispatchEvent(
	ctx context.Context,
	ev Event,
	//xops:borrowed
	term TermHandle,
) (Result, bool, error) {
	if ev.Kind == EventPasteStart {
		st.inPaste = true
		st.pasteBytes = 0
		st.pasteExceed = false
		return Result{}, false, nil
	}
	if ev.Kind == EventPasteEnd {
		return st.finishPaste(term)
	}
	if st.inPaste {
		st.handlePasteEvent(ev)
		return Result{}, false, nil
	}
	if st.searchMode {
		return st.handleSearchEvent(ctx, ev, term)
	}
	return st.handleNormalEvent(ctx, ev, term)
}

// handlePasteEvent 在括号粘贴模式下累计粘贴文本：强制字节上限并将内嵌换行折叠为空格，绝不自动提交执行。
func (st *editState) handlePasteEvent(ev Event) {
	if st.pasteExceed {
		return
	}
	var r rune
	switch ev.Kind {
	case EventEnter:
		r = ' '
	case EventTab:
		r = ' '
	case EventRune:
		if isUnsafeDisplayRune(ev.Rune) {
			return
		}
		r = ev.Rune
	default:
		return
	}
	rLen := utf8.RuneLen(r)
	if rLen < 0 {
		return
	}
	st.pasteBytes += rLen
	if st.pasteBytes > st.maxPasteBytes {
		st.pasteExceed = true
		return
	}
	st.insertRune(r)
}

func (st *editState) finishPaste(
	//xops:borrowed
	term TermHandle,
) (Result, bool, error) {
	exceeded := st.pasteExceed
	st.inPaste = false
	st.pasteBytes = 0
	st.pasteExceed = false
	if exceeded {
		_, _ = io.WriteString(term, carriageNewline)
		st.rs.cursorRow = 0
		return Result{}, true, i18n.EF(st.errSyntax, i18n.KeySFTPPasteTooLarge, i18n.Int("max", st.maxPasteBytes))
	}
	st.redraw(term)
	return Result{}, false, nil
}

func (st *editState) handleNormalEvent(
	ctx context.Context,
	ev Event,
	//xops:borrowed
	term TermHandle,
) (Result, bool, error) {
	switch ev.Kind {
	case EventEnter:
		finishLineOutput(term, &st.rs, st.prompt, st.buf)
		return Result{Line: string(st.buf)}, true, nil
	case EventCtrlC:
		st.rs.cursorRow = 0
		_, _ = io.WriteString(term, "^C"+carriageNewline)
		return Result{Interrupted: true}, true, nil
	case EventCtrlD:
		if len(st.buf) == 0 {
			_, _ = io.WriteString(term, carriageNewline)
			return Result{EOF: true}, true, nil
		}
		st.deleteAtCursor()
	case EventCtrlL:
		st.rs.cursorRow = 0
		_, _ = io.WriteString(term, clearScreenAndHome)
	case EventCtrlR:
		st.enterSearchMode()
	case EventTab:
		if act := st.handleTabComplete(ctx, term); act.needFetch {
			clearLineForCookedHandoff(term, &st.rs)
			return Result{
				NeedRemoteDir:    act.needRemoteDir,
				HasNeedRemoteDir: true,
				PendingBuf:       slices.Clone(st.buf),
				PendingCursor:    st.cursor,
			}, true, nil
		}
	case EventRune:
		if !isUnsafeDisplayRune(ev.Rune) {
			st.insertRune(ev.Rune)
		}
	default:
		st.applyMotionOrEdit(ev.Kind)
	}
	st.redraw(term)
	return Result{}, false, nil
}

func (st *editState) applyMotionOrEdit(kind EventKind) {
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
		st.backspaceCluster()
	case EventDelete:
		st.deleteAtCursor()
	case EventCtrlU:
		st.deleteRange(0, st.cursor)
		st.cursor = 0
	case EventCtrlK:
		st.deleteRange(st.cursor, len(st.buf))
	case EventCtrlW, EventAltBackspace:
		start := findPrevWord(st.buf, st.cursor)
		st.deleteRange(start, st.cursor)
		st.cursor = start
	case EventAltD:
		end := findNextWord(st.buf, st.cursor)
		st.deleteRange(st.cursor, end)
	case EventUp, EventCtrlP:
		st.historyPrev()
	case EventDown, EventCtrlN:
		st.historyNext()
	}
}

func (st *editState) insertRune(r rune) {
	rLen := utf8.RuneLen(r)
	if rLen < 0 || st.bufBytes+rLen > st.maxLineBytes {
		return
	}
	st.buf = slices.Insert(st.buf, st.cursor, r)
	st.bufBytes += rLen
	st.cursor++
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

func (st *editState) historyPrev() {
	if st.hist == nil || st.hist.Len() == 0 || st.histIdx <= 0 {
		return
	}
	if st.histIdx == st.hist.Len() {
		st.savedDraft = slices.Clone(st.buf)
	}
	st.histIdx--
	if entry, ok := st.hist.At(st.histIdx); ok {
		st.setSanitizedLine(entry)
	}
}

func (st *editState) historyNext() {
	if st.hist == nil || st.histIdx >= st.hist.Len() {
		return
	}
	st.histIdx++
	if st.histIdx == st.hist.Len() {
		st.setBuf(slices.Clone(st.savedDraft), len(st.savedDraft))
		return
	}
	if entry, ok := st.hist.At(st.histIdx); ok {
		st.setSanitizedLine(entry)
	}
}
