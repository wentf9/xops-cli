package lineedit

import (
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

const maxListRows = 6

type histSearchState struct {
	Active       bool
	Query        []rune
	Matches      []histSearchCandidate
	Selected     int
	HistoryEmpty bool
	SavedBuf     []rune
	SavedCursor  int
}

func (s *histSearchState) Open(lines []string, savedBuf []rune, savedCursor int) {
	s.Active = true
	s.Query = nil
	s.SavedBuf = slices.Clone(savedBuf)
	s.SavedCursor = savedCursor
	s.HistoryEmpty = len(lines) == 0
	s.Matches = filterHistSearch(lines, "")
	s.Selected = 0
}

func (s *histSearchState) Close() {
	s.Active = false
	s.Query = nil
	s.Matches = nil
	s.Selected = 0
	s.HistoryEmpty = false
	s.SavedBuf = nil
	s.SavedCursor = 0
}

func (s *histSearchState) RestoreDraft() ([]rune, int) {
	return slices.Clone(s.SavedBuf), s.SavedCursor
}

func (s *histSearchState) Found() bool {
	return len(s.Matches) > 0 && s.Selected >= 0 && s.Selected < len(s.Matches)
}

func (s *histSearchState) Current() (histSearchCandidate, bool) {
	if !s.Found() {
		return histSearchCandidate{}, false
	}
	return s.Matches[s.Selected], true
}

func (s *histSearchState) Refresh(lines []string) {
	s.HistoryEmpty = len(lines) == 0
	s.Matches = filterHistSearch(lines, string(s.Query))
	s.Selected = 0
}

func (s *histSearchState) AppendQueryRune(r rune, maxBytes int) bool {
	if termkit.IsUnsafeDisplayRune(r) {
		return false
	}
	rLen := utf8.RuneLen(r)
	if rLen < 0 || runesUTF8Len(s.Query)+rLen > maxBytes {
		return false
	}
	s.Query = append(s.Query, r)
	return true
}

func (s *histSearchState) AppendRune(lines []string, r rune, maxBytes int) bool {
	if !s.AppendQueryRune(r, maxBytes) {
		return false
	}
	s.Refresh(lines)
	return true
}

func (s *histSearchState) Backspace(lines []string) bool {
	if len(s.Query) == 0 {
		return false
	}
	s.Query = s.Query[:termkit.PrevCluster(s.Query, len(s.Query))]
	s.Refresh(lines)
	return true
}

func (s *histSearchState) DeletePrevWord(lines []string) bool {
	if len(s.Query) == 0 {
		return false
	}
	pos := len(s.Query)
	for pos > 0 && unicode.IsSpace(s.Query[pos-1]) {
		pos = termkit.PrevCluster(s.Query, pos)
	}
	for pos > 0 && !unicode.IsSpace(s.Query[pos-1]) {
		pos = termkit.PrevCluster(s.Query, pos)
	}
	s.Query = s.Query[:pos]
	s.Refresh(lines)
	return true
}

func (s *histSearchState) ClearQuery(lines []string) bool {
	if len(s.Query) == 0 {
		return false
	}
	s.Query = nil
	s.Refresh(lines)
	return true
}

func (s *histSearchState) StepOlder() bool {
	if len(s.Matches) == 0 || s.Selected+1 >= len(s.Matches) {
		return false
	}
	s.Selected++
	return true
}

func (s *histSearchState) StepNewer() bool {
	if len(s.Matches) == 0 || s.Selected <= 0 {
		return false
	}
	s.Selected--
	return true
}

func (s *histSearchState) CycleNext() {
	if len(s.Matches) == 0 {
		return
	}
	s.Selected = (s.Selected + 1) % len(s.Matches)
}

func (s *histSearchState) CyclePrev() {
	if len(s.Matches) == 0 {
		return
	}
	s.Selected = (s.Selected - 1 + len(s.Matches)) % len(s.Matches)
}

func (s *histSearchState) PageDown(availRows int) {
	if len(s.Matches) == 0 {
		return
	}
	lay := computeListLayout(availRows, len(s.Matches), s.Selected)
	if lay.curPage+1 >= lay.totalPages {
		return
	}
	slot := s.Selected % lay.pageSize
	s.Selected = min((lay.curPage+1)*lay.pageSize+slot, len(s.Matches)-1)
}

func (s *histSearchState) PageUp(availRows int) {
	if len(s.Matches) == 0 {
		return
	}
	lay := computeListLayout(availRows, len(s.Matches), s.Selected)
	if lay.curPage <= 0 {
		return
	}
	slot := s.Selected % lay.pageSize
	s.Selected = (lay.curPage-1)*lay.pageSize + slot
}

type listLayout struct {
	listRows   int
	pageSize   int
	totalPages int
	curPage    int
	showFooter bool
}

func computeListLayout(availRows, total, selected int) listLayout {
	listAvail := availRows - 1
	if listAvail <= 0 || total <= 0 {
		return listLayout{pageSize: 1, totalPages: 1}
	}
	showFooter := listAvail >= 2
	rows := 1
	if showFooter {
		rows = min(maxListRows, listAvail-1)
	}
	pageSize := max(rows, 1)
	totalPages := max((total+pageSize-1)/pageSize, 1)
	sel := min(max(selected, 0), total-1)
	return listLayout{
		listRows:   rows,
		pageSize:   pageSize,
		totalPages: totalPages,
		curPage:    sel / pageSize,
		showFooter: showFooter,
	}
}
