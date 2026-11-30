// Package tuitheme 提供 Bubble Tea v2 工作台共享的 Lipgloss v2 样式表与主题构造器。
//
// 核心约束：
//   - 仅依赖 charm.land/lipgloss/v2，严格 0 包级 var、0 init()、0 //nolint:；
//   - 所有样式值在实例字段内构造，保证多实例无共享可变状态。
package tuitheme

import "charm.land/lipgloss/v2"

// Theme 封装工作台各视觉区域所需的不可变 Lipgloss v2 样式集合。
type Theme struct {
	Title     lipgloss.Style
	TabActive lipgloss.Style
	TabIdle   lipgloss.Style
	BannerErr lipgloss.Style
	BannerWrn lipgloss.Style
	Selected  lipgloss.Style
	Muted     lipgloss.Style
	Section   lipgloss.Style
	Footer    lipgloss.Style
}

// NewDefaultTheme 构造工作台默认高对比度深色主题样式表。
func NewDefaultTheme() Theme {
	return Theme{
		Title:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7DCFFF")),
		TabActive: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#1A1B26")).Background(lipgloss.Color("#7AA2F7")).Padding(0, 1),
		TabIdle:   lipgloss.NewStyle().Foreground(lipgloss.Color("#A9B1D6")).Padding(0, 1),
		BannerErr: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#F7768E")).Padding(0, 1),
		BannerWrn: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#1A1B26")).Background(lipgloss.Color("#E0AF68")).Padding(0, 1),
		Selected:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#9ECE6A")),
		Muted:     lipgloss.NewStyle().Foreground(lipgloss.Color("#787C99")),
		Section:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#BB9AF7")),
		Footer:    lipgloss.NewStyle().Foreground(lipgloss.Color("#C0CAF5")),
	}
}
