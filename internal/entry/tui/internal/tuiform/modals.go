package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ConfirmModal 提供危险操作（如删除托管节点）的显式二次确认弹窗状态机。
type ConfirmModal struct {
	active     bool
	nodeID     string
	submitting bool
	err        error
}

// Open 打开删除确认弹窗。
func (c *ConfirmModal) Open(nodeID string) {
	*c = ConfirmModal{active: true, nodeID: strings.TrimSpace(nodeID)}
}

// Close 关闭确认弹窗。
func (c *ConfirmModal) Close() {
	c.active = false
	c.submitting = false
	c.err = nil
}

// Active / NodeID / Submitting / Err 提供只读状态访问器。
func (c *ConfirmModal) Active() bool     { return c != nil && c.active }
func (c *ConfirmModal) NodeID() string   { return c.nodeID }
func (c *ConfirmModal) Submitting() bool { return c != nil && c.submitting }
func (c *ConfirmModal) Err() error       { return c.err }

// SetResult 处理删除结果：成功关闭弹窗，失败保留并显示错误。
func (c *ConfirmModal) SetResult(err error) {
	c.submitting = false
	if err == nil {
		c.Close()
		return
	}
	c.err = err
}

// HandleKey 处理 y/Enter 确认或 n/Esc 取消按键。
func (c *ConfirmModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !c.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc", "n", "N":
		c.Close()
		return ModalCanceled
	case "y", "Y", "enter":
		if c.submitting {
			return ModalNone
		}
		c.submitting = true
		c.err = nil
		return ModalSubmitted
	default:
		return ModalNone
	}
}

// BatchTagModal 实现面向多选托管节点的批量增/删标签弹窗状态机。
type BatchTagModal struct {
	active     bool
	nodeIDs    []string
	focus      int // 0: addTags, 1: removeTags
	addText    string
	removeText string
	submitting bool
	err        error
}

// Open 打开批量标签弹窗并复制受影响节点 ID 列表。
func (b *BatchTagModal) Open(nodeIDs []string) {
	*b = BatchTagModal{
		active:  true,
		nodeIDs: slices.Clone(nodeIDs),
	}
}

// Close 关闭批量标签弹窗。
func (b *BatchTagModal) Close() {
	b.active = false
	b.submitting = false
	b.err = nil
}

// Active / NodeIDs / Focus / AddText / RemoveText / Submitting / Err 提供只读状态访问器。
func (b *BatchTagModal) Active() bool       { return b != nil && b.active }
func (b *BatchTagModal) NodeIDs() []string  { return slices.Clone(b.nodeIDs) }
func (b *BatchTagModal) Focus() int         { return b.focus }
func (b *BatchTagModal) AddText() string    { return b.addText }
func (b *BatchTagModal) RemoveText() string { return b.removeText }
func (b *BatchTagModal) Submitting() bool   { return b != nil && b.submitting }
func (b *BatchTagModal) Err() error         { return b.err }

// SetResult 处理批量标签执行结果：无错误则关闭弹窗，有错误则展示内联报错。
func (b *BatchTagModal) SetResult(err error) {
	b.submitting = false
	if err == nil {
		b.Close()
		return
	}
	b.err = err
}

// HandleKey 处理 Tab/Up/Down 切换字段、文本编辑、Enter 提交与 Esc 取消。
func (b *BatchTagModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !b.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		b.Close()
		return ModalCanceled
	case "tab", "shift+tab", "up", "down":
		b.focus = (b.focus + 1) % 2
		return ModalNone
	case "enter":
		if b.submitting {
			return ModalNone
		}
		return ModalSubmitted
	default:
		b.editActiveField(msg)
		return ModalNone
	}
}

func (b *BatchTagModal) editActiveField(msg tea.KeyPressMsg) {
	if b.focus == 0 {
		if next, changed := EditRuneText(b.addText, msg, maxFormFieldRunes); changed {
			b.addText = next
			b.err = nil
		}
		return
	}
	if next, changed := EditRuneText(b.removeText, msg, maxFormFieldRunes); changed {
		b.removeText = next
		b.err = nil
	}
}

// ParseChanges 校验并解析待新增与待移除标签列表；两者均为空时失败关闭。
func (b *BatchTagModal) ParseChanges() (addTags, removeTags []inventory.Tag, err error) {
	addTags, err = ParseTags(SplitCSV(b.addText))
	if err != nil {
		b.err = i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
		return nil, nil, b.err
	}
	removeTags, err = ParseTags(SplitCSV(b.removeText))
	if err != nil {
		b.err = i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
		return nil, nil, b.err
	}
	if len(addTags) == 0 && len(removeTags) == 0 {
		b.err = i18n.E(i18n.KeyTUIErrBatchTagEmpty)
		return nil, nil, b.err
	}
	b.submitting = true
	b.err = nil
	return addTags, removeTags, nil
}

// LogSourceMode 标识日志源选择弹窗当前的选项卡（手动远端路径或 Docker 容器列表，永久零 /var/log 扫描）。
type LogSourceMode uint8

const (
	// LogSourceManualPath 手动输入远端日志绝对路径。
	LogSourceManualPath LogSourceMode = iota
	// LogSourceDockerContainer 从 Engine.ListDockerContainers 返回的容器中选取日志源。
	LogSourceDockerContainer
)

// LogSourceModal 实现日志源选择弹窗状态机（手动路径输入 + 受控 Docker 容器选择器，严禁自动枚举远端文件）。
type LogSourceModal struct {
	active        bool
	target        string
	mode          LogSourceMode
	pathInput     string
	containers    []engine.DockerContainerSummary
	selectedIdx   int
	dockerLoading bool
	dockerLoaded  bool
	err           error
}

// Open 打开日志源选择弹窗，预填当前手动路径与默认选项卡。
func (l *LogSourceModal) Open(target, defaultPath string, mode LogSourceMode) {
	pathVal := strings.TrimSpace(defaultPath)
	if pathVal == "" {
		pathVal = "/var/log/syslog"
	}
	*l = LogSourceModal{
		active:    true,
		target:    strings.TrimSpace(target),
		mode:      mode,
		pathInput: pathVal,
	}
}

// Close 关闭日志源弹窗。
func (l *LogSourceModal) Close() {
	l.active = false
	l.dockerLoading = false
	l.err = nil
}

// 只读状态访问器供渲染层与测试断言使用。
func (l *LogSourceModal) Active() bool        { return l != nil && l.active }
func (l *LogSourceModal) Target() string      { return l.target }
func (l *LogSourceModal) Mode() LogSourceMode { return l.mode }
func (l *LogSourceModal) PathInput() string   { return l.pathInput }
func (l *LogSourceModal) Containers() []engine.DockerContainerSummary {
	return slices.Clone(l.containers)
}
func (l *LogSourceModal) SelectedIdx() int    { return l.selectedIdx }
func (l *LogSourceModal) DockerLoading() bool { return l != nil && l.dockerLoading }
func (l *LogSourceModal) DockerLoaded() bool  { return l != nil && l.dockerLoaded }
func (l *LogSourceModal) Err() error          { return l.err }

// MarkDockerLoading 标记正在异步拉取 Docker 容器列表。
func (l *LogSourceModal) MarkDockerLoading() {
	l.dockerLoading = true
	l.err = nil
}

// SetDockerResult 更新异步 ListDockerContainers 返回结果。
func (l *LogSourceModal) SetDockerResult(containers []engine.DockerContainerSummary, err error) {
	l.dockerLoading = false
	if err != nil {
		l.err = err
		return
	}
	l.dockerLoaded = true
	l.containers = slices.Clone(containers)
	l.selectedIdx = ClampIndex(l.selectedIdx, len(l.containers))
	l.err = nil
}

// HandleKey 处理日志源选择弹窗按键事件。
func (l *LogSourceModal) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !l.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		l.Close()
		return ModalCanceled
	case "tab", "shift+tab":
		return l.toggleTab()
	case "enter":
		return ModalSubmitted
	default:
		return l.handleModeKey(msg)
	}
}

func (l *LogSourceModal) toggleTab() ModalOutcome {
	l.err = nil
	if l.mode == LogSourceManualPath {
		l.mode = LogSourceDockerContainer
		if !l.dockerLoaded && !l.dockerLoading {
			l.dockerLoading = true
			return ModalReloadDocker
		}
		return ModalNone
	}
	l.mode = LogSourceManualPath
	return ModalNone
}

func (l *LogSourceModal) handleModeKey(msg tea.KeyPressMsg) ModalOutcome {
	if l.mode == LogSourceDockerContainer {
		switch msg.String() {
		case "up", "k":
			l.selectedIdx = ClampIndex(l.selectedIdx-1, len(l.containers))
		case "down", "j":
			l.selectedIdx = ClampIndex(l.selectedIdx+1, len(l.containers))
		case "r":
			if !l.dockerLoading {
				l.dockerLoading = true
				l.err = nil
				return ModalReloadDocker
			}
		}
		return ModalNone
	}
	if next, changed := EditRuneText(l.pathInput, msg, maxFormFieldRunes); changed {
		l.pathInput = next
		l.err = nil
	}
	return ModalNone
}

// BuildTarget 校验当前选择并构造强类型 engine.LogTarget 及可读标签。
func (l *LogSourceModal) BuildTarget() (engine.LogTarget, string, error) {
	var zeroTarget engine.LogTarget
	if l.mode == LogSourceDockerContainer {
		if len(l.containers) == 0 || l.selectedIdx < 0 || l.selectedIdx >= len(l.containers) {
			l.err = i18n.E(i18n.KeyTUIErrLogSourceInvalid)
			return zeroTarget, "", l.err
		}
		name := l.containers[l.selectedIdx].Name
		target, err := engine.NewDockerLogTarget(name)
		if err != nil {
			l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
			return zeroTarget, "", l.err
		}
		return target, "docker:" + name, nil
	}
	rp, err := pathalg.ParseRemotePath(strings.TrimSpace(l.pathInput))
	if err != nil {
		l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
		return zeroTarget, "", l.err
	}
	target, err := engine.NewFileLogTarget(rp)
	if err != nil {
		l.err = i18n.Wrap(err, i18n.KeyTUIErrLogSourceInvalid)
		return zeroTarget, "", l.err
	}
	return target, rp.String(), nil
}
