// Package tuitheme 提供 Bubble Tea v2 工作台共享的 Lipgloss v2 明暗自适应样式表与彩色进度条渲染器。
//
// 核心约束：
//   - 仅依赖 charm.land/lipgloss/v2 与纯标准库，严格 0 包级 var、0 init()、0 //nolint:；
//   - 所有样式值在实例字段内按终端明暗背景（tea.BackgroundColorMsg.IsDark）无共享构造。
package tuitheme

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

const (
	// DefaultProgressBarWidth 定义 CPU/内存/磁盘可视化进度条默认单元格宽度。
	DefaultProgressBarWidth = 18
	barWarnThreshold        = 60.0
	barCritThreshold        = 85.0
)

// Theme 封装工作台各视觉区域与模态覆层所需的不可变 Lipgloss v2 语义样式集合。
type Theme struct {
	IsDark        bool
	Title         lipgloss.Style
	TabActive     lipgloss.Style
	TabIdle       lipgloss.Style
	BannerErr     lipgloss.Style
	BannerWrn     lipgloss.Style
	Selected      lipgloss.Style
	MultiSelected lipgloss.Style
	Muted         lipgloss.Style
	Section       lipgloss.Style
	Footer        lipgloss.Style
	BarLow        lipgloss.Style
	BarWarn       lipgloss.Style
	BarCrit       lipgloss.Style
	BarTrack      lipgloss.Style
	ModalBorder   lipgloss.Style
	ModalTitle    lipgloss.Style
	FieldActive   lipgloss.Style
	FieldIdle     lipgloss.Style
	FieldErr      lipgloss.Style
	Success       lipgloss.Style
	LogHighlight  lipgloss.Style
	PausedBadge   lipgloss.Style
}

// NewDefaultTheme 构造工作台默认高对比度深色主题（Tokyo Night 调色板）。
func NewDefaultTheme() Theme {
	return NewTheme(true)
}

// NewTheme 按终端背景深浅（isDark=true 为深色 Tokyo Night，false 为高对比度浅色）构造自适应主题。
func NewTheme(isDark bool) Theme {
	pick := lipgloss.LightDark(isDark)
	accent := pick(lipgloss.Color("#1D4ED8"), lipgloss.Color("#7AA2F7"))
	accentFg := pick(lipgloss.Color("#FFFFFF"), lipgloss.Color("#1A1B26"))
	titleFg := pick(lipgloss.Color("#0369A1"), lipgloss.Color("#7DCFFF"))
	idleFg := pick(lipgloss.Color("#475569"), lipgloss.Color("#A9B1D6"))
	mutedFg := pick(lipgloss.Color("#64748B"), lipgloss.Color("#787C99"))
	sectionFg := pick(lipgloss.Color("#6D28D9"), lipgloss.Color("#BB9AF7"))
	footerFg := pick(lipgloss.Color("#0F172A"), lipgloss.Color("#C0CAF5"))
	okFg := pick(lipgloss.Color("#15803D"), lipgloss.Color("#9ECE6A"))
	warnFg := pick(lipgloss.Color("#B45309"), lipgloss.Color("#E0AF68"))
	critFg := pick(lipgloss.Color("#B91C1C"), lipgloss.Color("#F7768E"))
	trackFg := pick(lipgloss.Color("#CBD5E1"), lipgloss.Color("#3B4261"))
	multiFg := pick(lipgloss.Color("#0F766E"), lipgloss.Color("#2AC3DE"))
	hlBg := pick(lipgloss.Color("#FDE047"), lipgloss.Color("#E0AF68"))
	hlFg := pick(lipgloss.Color("#0F172A"), lipgloss.Color("#1A1B26"))

	return Theme{
		IsDark:        isDark,
		Title:         lipgloss.NewStyle().Bold(true).Foreground(titleFg),
		TabActive:     lipgloss.NewStyle().Bold(true).Foreground(accentFg).Background(accent).Padding(0, 1),
		TabIdle:       lipgloss.NewStyle().Foreground(idleFg).Padding(0, 1),
		BannerErr:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(critFg).Padding(0, 1),
		BannerWrn:     lipgloss.NewStyle().Bold(true).Foreground(hlFg).Background(warnFg).Padding(0, 1),
		Selected:      lipgloss.NewStyle().Bold(true).Foreground(okFg),
		MultiSelected: lipgloss.NewStyle().Bold(true).Foreground(multiFg),
		Muted:         lipgloss.NewStyle().Foreground(mutedFg),
		Section:       lipgloss.NewStyle().Bold(true).Foreground(sectionFg),
		Footer:        lipgloss.NewStyle().Foreground(footerFg),
		BarLow:        lipgloss.NewStyle().Foreground(okFg),
		BarWarn:       lipgloss.NewStyle().Foreground(warnFg),
		BarCrit:       lipgloss.NewStyle().Foreground(critFg),
		BarTrack:      lipgloss.NewStyle().Foreground(trackFg),
		ModalBorder:   lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 1),
		ModalTitle:    lipgloss.NewStyle().Bold(true).Foreground(accent),
		FieldActive:   lipgloss.NewStyle().Bold(true).Foreground(accent),
		FieldIdle:     lipgloss.NewStyle().Foreground(footerFg),
		FieldErr:      lipgloss.NewStyle().Bold(true).Foreground(critFg),
		Success:       lipgloss.NewStyle().Bold(true).Foreground(okFg),
		LogHighlight:  lipgloss.NewStyle().Bold(true).Foreground(hlFg).Background(hlBg),
		PausedBadge:   lipgloss.NewStyle().Bold(true).Foreground(hlFg).Background(warnFg).Padding(0, 1),
	}
}

// ProgressStyle 根据百分比阈值返回分级颜色样式：绿 <60%、黄 60%..85%、红 >85%。
func (t Theme) ProgressStyle(percent float64) lipgloss.Style {
	switch {
	case math.IsNaN(percent) || math.IsInf(percent, 0):
		return t.Muted
	case percent > barCritThreshold:
		return t.BarCrit
	case percent >= barWarnThreshold:
		return t.BarWarn
	default:
		return t.BarLow
	}
}

// RenderProgressBar 以纯 Go Unicode 块字符与主题阈值配色渲染 [███░░░] 可视化进度条；
// 对 NaN/±Inf 及越界值自动安全夹紧至 [0, 100]，确保单帧异常不破坏布局。
func RenderProgressBar(t Theme, percent float64, width int) string {
	if width <= 0 {
		width = DefaultProgressBarWidth
	}
	if math.IsNaN(percent) || math.IsInf(percent, 0) {
		return "[" + t.BarTrack.Render(strings.Repeat("░", width)) + "]"
	}
	clamped := min(max(percent, 0.0), 100.0)
	filled := int(math.Round(clamped / 100.0 * float64(width)))
	filled = min(max(filled, 0), width)
	empty := width - filled

	var b strings.Builder
	b.WriteByte('[')
	if filled > 0 {
		b.WriteString(t.ProgressStyle(clamped).Render(strings.Repeat("█", filled)))
	}
	if empty > 0 {
		b.WriteString(t.BarTrack.Render(strings.Repeat("░", empty)))
	}
	b.WriteByte(']')
	return b.String()
}
