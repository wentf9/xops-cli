package tuiform

import (
	"cmp"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// OptionChoice 表示一个可直接勾选的已有选项及其结构化摘要。
type OptionChoice struct {
	Value          string
	User           string
	ProxyLabel     string
	PrivilegeLabel string
	Tags           []string
	Description    string
	MatchCount     int
	TargetTotal    int
}

func cloneOptionChoices(in []OptionChoice) []OptionChoice {
	if len(in) == 0 {
		return nil
	}
	out := make([]OptionChoice, len(in))
	for i, c := range in {
		c.Tags = slices.Clone(c.Tags)
		out[i] = c
	}
	return out
}

func choicesFromStrings(vals []string) []OptionChoice {
	if len(vals) == 0 {
		return nil
	}
	out := make([]OptionChoice, 0, len(vals))
	for _, v := range vals {
		if tr := strings.TrimSpace(v); tr != "" {
			out = append(out, OptionChoice{Value: tr})
		}
	}
	return out
}

func choicesFromProfiles(profs []ProfileItem) []OptionChoice {
	if len(profs) == 0 {
		return nil
	}
	out := make([]OptionChoice, 0, len(profs))
	for _, p := range profs {
		if id := strings.TrimSpace(p.ID); id != "" {
			out = append(out, OptionChoice{
				Value:          id,
				User:           p.User,
				ProxyLabel:     p.ProxyLabel,
				PrivilegeLabel: p.PrivilegeLabel,
				Tags:           slices.Clone(p.Tags),
				Description:    p.Description,
			})
		}
	}
	return out
}

// BuildBatchTagAddChoices 构建批量新增标签的候选列表：未全覆盖目标节点的标签排在前，已全覆盖的排在后。
func BuildBatchTagAddChoices(allTags []string, targets []HostItem) []OptionChoice {
	counts := countTargetDirectTags(targets)
	tagSet := sliceToSet(allTags)
	for t := range counts {
		tagSet[t] = true
	}
	if len(tagSet) == 0 {
		return nil
	}
	total := len(targets)
	out := make([]OptionChoice, 0, len(tagSet))
	for t := range tagSet {
		out = append(out, OptionChoice{
			Value:       t,
			MatchCount:  counts[t],
			TargetTotal: total,
		})
	}
	slices.SortFunc(out, func(a, b OptionChoice) int {
		aAll := total > 0 && a.MatchCount >= total
		bAll := total > 0 && b.MatchCount >= total
		if aAll != bAll {
			if aAll {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return out
}

// BuildBatchTagRemoveChoices 仅收集目标节点上实际存在的直接标签，按覆盖节点数降序排列。
func BuildBatchTagRemoveChoices(targets []HostItem) []OptionChoice {
	counts := countTargetDirectTags(targets)
	if len(counts) == 0 {
		return nil
	}
	total := len(targets)
	out := make([]OptionChoice, 0, len(counts))
	for t, cnt := range counts {
		out = append(out, OptionChoice{
			Value:       t,
			MatchCount:  cnt,
			TargetTotal: total,
		})
	}
	slices.SortFunc(out, func(a, b OptionChoice) int {
		return cmp.Or(cmp.Compare(b.MatchCount, a.MatchCount), cmp.Compare(a.Value, b.Value))
	})
	return out
}

// BuildBatchProfileChoices 构建批量挂载/解绑复用模板的候选列表。
func BuildBatchProfileChoices(profiles []ProfileItem, targets []HostItem, isDetach bool) []OptionChoice {
	counts := countTargetProfiles(targets)
	profMap := make(map[string]ProfileItem, len(profiles)+len(counts))
	for _, p := range profiles {
		if id := strings.TrimSpace(p.ID); id != "" {
			profMap[id] = p
		}
	}
	for pid := range counts {
		if _, exists := profMap[pid]; !exists {
			profMap[pid] = ProfileItem{ID: pid}
		}
	}
	total := len(targets)
	out := make([]OptionChoice, 0, len(profMap))
	for id, p := range profMap {
		cnt := counts[id]
		if isDetach && cnt == 0 {
			continue
		}
		out = append(out, OptionChoice{
			Value:          id,
			User:           p.User,
			ProxyLabel:     p.ProxyLabel,
			PrivilegeLabel: p.PrivilegeLabel,
			Tags:           slices.Clone(p.Tags),
			Description:    p.Description,
			MatchCount:     cnt,
			TargetTotal:    total,
		})
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b OptionChoice) int {
		if isDetach {
			return cmp.Or(cmp.Compare(b.MatchCount, a.MatchCount), cmp.Compare(a.Value, b.Value))
		}
		aAll := total > 0 && a.MatchCount >= total
		bAll := total > 0 && b.MatchCount >= total
		if aAll != bAll {
			if aAll {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return out
}

func countTargetDirectTags(targets []HostItem) map[string]int {
	counts := make(map[string]int)
	for _, item := range targets {
		seen := make(map[string]bool, len(item.Tags))
		for _, raw := range item.Tags {
			if t := strings.TrimSpace(raw); t != "" && !seen[t] {
				seen[t] = true
				counts[t]++
			}
		}
	}
	return counts
}

func countTargetProfiles(targets []HostItem) map[string]int {
	counts := make(map[string]int)
	for _, item := range targets {
		seen := make(map[string]bool, len(item.Profiles))
		for _, raw := range item.Profiles {
			if p := strings.TrimSpace(raw); p != "" && !seen[p] {
				seen[p] = true
				counts[p]++
			}
		}
	}
	return counts
}

func csvActiveFilterToken(raw string, options []OptionChoice) string {
	tail := raw
	if idx := strings.LastIndexByte(raw, ','); idx >= 0 {
		tail = raw[idx+1:]
	}
	tail = strings.TrimSpace(tail)
	if tail == "" {
		return ""
	}
	for _, opt := range options {
		if opt.Value == tail {
			return ""
		}
	}
	return tail
}

func filterOptionChoices(options []OptionChoice, query string) []OptionChoice {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return options
	}
	out := make([]OptionChoice, 0, len(options))
	for _, opt := range options {
		if optionChoiceMatches(opt, q) {
			out = append(out, opt)
		}
	}
	return out
}

func optionChoiceMatches(opt OptionChoice, lowerQuery string) bool {
	if containsAnyFold(lowerQuery, opt.Value, opt.User, opt.ProxyLabel, opt.PrivilegeLabel, opt.Description) {
		return true
	}
	return containsFoldInSlice(opt.Tags, lowerQuery)
}

func csvHasToken(raw, value string) bool {
	return slices.Contains(SplitCSV(raw), value)
}

func toggleCSVOption(lb *termkit.LineBuf, value string, options []OptionChoice, maxItems int) (changed, exceeded bool) {
	raw := lb.Text()
	hasPartialTail := csvActiveFilterToken(raw, options) != ""
	var tokens []string
	if hasPartialTail {
		if idx := strings.LastIndexByte(raw, ','); idx >= 0 {
			tokens = dedupeStringsPreserveOrder(SplitCSV(raw[:idx]))
		}
	} else {
		tokens = dedupeStringsPreserveOrder(SplitCSV(raw))
	}
	if idx := slices.Index(tokens, value); idx >= 0 {
		tokens = slices.Delete(tokens, idx, idx+1)
	} else {
		if maxItems > 0 && len(tokens) >= maxItems {
			return false, true
		}
		tokens = append(tokens, value)
	}
	lb.SetText(strings.Join(tokens, ","))
	return true, false
}

func dedupeStringsPreserveOrder(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func indexOfOptionValue(opts []OptionChoice, value string) int {
	for i, opt := range opts {
		if opt.Value == value {
			return i
		}
	}
	return -1
}

func isSpaceKey(msg tea.KeyPressMsg) bool {
	if msg.Mod != 0 {
		return false
	}
	return msg.Code == tea.KeySpace || msg.Text == " " || msg.String() == "space" || msg.String() == " "
}

// OptionPicker 为节点表单字段提供带实时搜索过滤的交互式选项选择器（支持单选与有序多选）。
type OptionPicker struct {
	active        bool
	multi         bool
	allowSpace    bool
	maxItems      int
	maxErrField   string
	options       []OptionChoice
	filterBuf     termkit.LineBuf
	cursor        int
	selectedOrder []string
	touched       bool
	err           error
}

func (p *OptionPicker) OpenMulti(options []OptionChoice, currentCSV string, maxItems int, maxErrField string) {
	*p = OptionPicker{
		active:        true,
		multi:         true,
		maxItems:      maxItems,
		maxErrField:   maxErrField,
		options:       cloneOptionChoices(options),
		filterBuf:     termkit.NewLineBuf(maxFormFieldRunes),
		selectedOrder: dedupeStringsPreserveOrder(SplitCSV(currentCSV)),
	}
}

func (p *OptionPicker) OpenSingle(options []OptionChoice, currentVal string, allowSpace bool) {
	cloned := cloneOptionChoices(options)
	trimmed := strings.TrimSpace(currentVal)
	var sel []string
	cursor := 0
	if trimmed != "" {
		sel = []string{trimmed}
		if idx := indexOfOptionValue(cloned, trimmed); idx >= 0 {
			cursor = idx
		}
	}
	*p = OptionPicker{
		active:        true,
		multi:         false,
		allowSpace:    allowSpace,
		options:       cloned,
		filterBuf:     termkit.NewLineBuf(maxFormFieldRunes),
		cursor:        cursor,
		selectedOrder: sel,
	}
}

func (p *OptionPicker) Close() {
	p.active = false
	p.err = nil
}

func (p *OptionPicker) Active() bool             { return p != nil && p.active }
func (p *OptionPicker) IsMulti() bool            { return p != nil && p.multi }
func (p *OptionPicker) AllowSpace() bool         { return p != nil && p.allowSpace }
func (p *OptionPicker) MaxItems() int            { return p.maxItems }
func (p *OptionPicker) SelectedCount() int       { return len(p.selectedOrder) }
func (p *OptionPicker) FilterText() string       { return p.filterBuf.Text() }
func (p *OptionPicker) Err() error               { return p.err }
func (p *OptionPicker) TotalOptions() int        { return len(p.options) }
func (p *OptionPicker) ResultText() string       { return strings.Join(p.selectedOrder, ",") }
func (p *OptionPicker) SelectedValues() []string { return slices.Clone(p.selectedOrder) }

func (p *OptionPicker) IsSelected(val string) bool {
	return slices.Contains(p.selectedOrder, val)
}

func (p *OptionPicker) FilteredOptions() []OptionChoice {
	if p == nil {
		return nil
	}
	return filterOptionChoices(p.options, p.filterBuf.Text())
}

func (p *OptionPicker) Cursor() int {
	if p == nil {
		return 0
	}
	return ClampIndex(p.cursor, len(p.FilteredOptions()))
}

func (p *OptionPicker) FilterCursorCol() int {
	if p == nil || !p.active {
		return 0
	}
	cp := p.filterBuf
	_, col := cp.VisibleWindow(0)
	return col
}

func (p *OptionPicker) FilterViewport(maxCols int) (visible string, cursorCol int) {
	if p == nil || !p.active {
		return "", 0
	}
	cp := p.filterBuf
	return cp.VisibleWindow(maxCols)
}

func (p *OptionPicker) HandlePaste(text string) bool {
	if !p.active {
		return false
	}
	if p.filterBuf.InsertPaste(text) {
		p.cursor = 0
		p.err = nil
		return true
	}
	return false
}

func (p *OptionPicker) HandleKey(msg tea.KeyPressMsg) (done, confirmed bool) {
	if !p.active {
		return false, false
	}
	filtered := p.FilteredOptions()
	switch msg.String() {
	case "esc":
		p.Close()
		return true, false
	case "up", "ctrl+p":
		p.cursor = ClampIndex(p.Cursor()-1, len(filtered))
		return false, false
	case "down", "ctrl+n":
		p.cursor = ClampIndex(p.Cursor()+1, len(filtered))
		return false, false
	case "pgup":
		p.cursor = ClampIndex(p.Cursor()-5, len(filtered))
		return false, false
	case "pgdown":
		p.cursor = ClampIndex(p.Cursor()+5, len(filtered))
		return false, false
	case "enter":
		return p.handleEnter(filtered)
	default:
		if !p.allowSpace && isSpaceKey(msg) {
			return p.handleSpace(filtered)
		}
		prev := p.filterBuf.Text()
		if EditLineBuf(&p.filterBuf, msg) {
			p.err = nil
			if p.filterBuf.Text() != prev {
				p.cursor = 0
			}
		}
		return false, false
	}
}

func (p *OptionPicker) handleEnter(filtered []OptionChoice) (done, confirmed bool) {
	if !p.multi {
		if len(filtered) == 0 {
			return false, false
		}
		p.selectedOrder = []string{filtered[p.Cursor()].Value}
		p.Close()
		return true, true
	}
	if !p.touched && len(p.selectedOrder) == 0 && len(filtered) > 0 {
		p.selectedOrder = []string{filtered[p.Cursor()].Value}
	}
	p.Close()
	return true, true
}

func (p *OptionPicker) handleSpace(filtered []OptionChoice) (done, confirmed bool) {
	if len(filtered) == 0 {
		return false, false
	}
	val := filtered[p.Cursor()].Value
	if !p.multi {
		if len(p.selectedOrder) == 1 && p.selectedOrder[0] == val && strings.TrimSpace(p.filterBuf.Text()) == "" {
			p.selectedOrder = nil
		} else {
			p.selectedOrder = []string{val}
		}
		p.touched = true
		p.Close()
		return true, true
	}
	p.toggleMultiValue(val)
	return false, false
}

func (p *OptionPicker) toggleMultiValue(val string) {
	if idx := slices.Index(p.selectedOrder, val); idx >= 0 {
		p.selectedOrder = slices.Delete(p.selectedOrder, idx, idx+1)
		p.touched = true
		p.err = nil
		return
	}
	if p.maxItems > 0 && len(p.selectedOrder) >= p.maxItems {
		field := p.maxErrField
		if field == "" {
			field = "options"
		}
		p.err = i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", field))
		return
	}
	p.selectedOrder = append(p.selectedOrder, val)
	p.touched = true
	p.err = nil
}
