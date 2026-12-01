package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// 节点 CRUD 表单支持的认证方式与提权策略枚举文本。
const (
	AuthModeAgent          = "agent"
	AuthModePrivateKey     = "private_key"
	AuthModePasswordRef    = "password_ref"
	AuthModePasswordPrompt = "password_prompt"

	NodeFormFieldCount = 10
	maxFormFieldRunes  = 256
)

// NodeFormField 标识 3 实体节点表单当前聚焦的输入行索引。
type NodeFormField int

const (
	NodeFieldID NodeFormField = iota
	NodeFieldEndpoint
	NodeFieldUser
	NodeFieldAuthMode
	NodeFieldCredential
	NodeFieldAliases
	NodeFieldTags
	NodeFieldGroup
	NodeFieldPrivilege
	NodeFieldDescription
)

// NodeBundle 承载 3 实体表单校验通过后构造的原子资产包（Host + Identity + Node）以及编辑态字段变更标记。
type NodeBundle struct {
	Host            inventory.Host
	Identity        inventory.Identity
	Node            inventory.Node
	IsEdit          bool
	AuthTouched     bool
	PrivTouched     bool
	HostChanged     bool
	IdentityChanged bool
}

// NodeForm 实现 3 实体（Host + Identity + Node）新增与编辑模态表单纯状态机（零副作用）。
type NodeForm struct {
	active        bool
	isEdit        bool
	origHostID    string
	origIdentID   string
	origValues    [NodeFormFieldCount]string
	focus         NodeFormField
	values        [NodeFormFieldCount]string
	authIdx       int
	privIdx       int
	submitting    bool
	probing       bool
	probeFeedback domi18n.Message
	err           error
}

func authModeOptions() []string {
	return []string{AuthModeAgent, AuthModePrivateKey, AuthModePasswordRef, AuthModePasswordPrompt}
}

func privilegeOptions() []string {
	return []string{"none", "sudo", "sudo-nopass", "doas", "doas-nopass", "su", "auto"}
}

// OpenCreate 打开空白新建托管节点表单。
func (f *NodeForm) OpenCreate() {
	*f = NodeForm{
		active: true,
		focus:  NodeFieldID,
	}
	f.values[NodeFieldAuthMode] = authModeOptions()[0]
	f.values[NodeFieldPrivilege] = privilegeOptions()[0]
}

// OpenEdit 使用已有托管节点 HostItem 预填充编辑表单（保留既有 HostID 与 IdentityID）。
func (f *NodeForm) OpenEdit(item HostItem) {
	group, otherTags := splitGroupTag(item.Tags)
	authIdx := max(slices.Index(authModeOptions(), item.AuthMode), 0)
	privLabel := formatPrivilegeOption(item.PrivilegeMethod, item.PrivilegeNonInteractive)
	privIdx := max(slices.Index(privilegeOptions(), privLabel), 0)
	cred := item.KeyPath
	if item.AuthMode == AuthModePasswordRef {
		cred = item.PasswordRef
	}
	*f = NodeForm{
		active:      true,
		isEdit:      true,
		origHostID:  item.HostID,
		origIdentID: item.IdentityID,
		focus:       NodeFieldEndpoint,
		authIdx:     authIdx,
		privIdx:     privIdx,
	}
	f.values[NodeFieldID] = item.NodeID
	f.values[NodeFieldEndpoint] = item.Endpoint
	f.values[NodeFieldUser] = item.User
	f.values[NodeFieldAuthMode] = authModeOptions()[authIdx]
	f.values[NodeFieldCredential] = cred
	f.values[NodeFieldAliases] = strings.Join(item.Aliases, ",")
	f.values[NodeFieldTags] = strings.Join(otherTags, ",")
	f.values[NodeFieldGroup] = group
	f.values[NodeFieldPrivilege] = privilegeOptions()[privIdx]
	f.values[NodeFieldDescription] = item.Description
	f.origValues = f.values
}

// Close 关闭表单并清理瞬时错误态。
func (f *NodeForm) Close() {
	f.active = false
	f.submitting = false
	f.probing = false
	f.err = nil
}

// 只读状态访问器供纯视图渲染与测试断言使用。
func (f *NodeForm) Active() bool                     { return f != nil && f.active }
func (f *NodeForm) IsEdit() bool                     { return f != nil && f.isEdit }
func (f *NodeForm) Focus() NodeFormField             { return f.focus }
func (f *NodeForm) Value(field NodeFormField) string { return f.values[field] }
func (f *NodeForm) Submitting() bool                 { return f != nil && f.submitting }
func (f *NodeForm) Probing() bool                    { return f != nil && f.probing }
func (f *NodeForm) ProbeFeedback() domi18n.Message   { return f.probeFeedback }
func (f *NodeForm) Err() error                       { return f.err }

// SetSaveResult 处理异步 UpsertManagedNodeBundle 返回结果：成功关闭表单；冲突/失败保留表单输入供重试。
func (f *NodeForm) SetSaveResult(err error) {
	f.submitting = false
	if err == nil {
		f.Close()
		return
	}
	f.err = err
}

// SetProbeResult 更新表单内联探测结果反馈。
func (f *NodeForm) SetProbeResult(msg domi18n.Message, err error) {
	f.probing = false
	if err != nil {
		var zeroMsg domi18n.Message
		f.err = err
		f.probeFeedback = zeroMsg
		return
	}
	f.err = nil
	f.probeFeedback = msg
}

// MarkValidationErr 将表单校验错误挂回表单内联提示并恢复可编辑状态。
func (f *NodeForm) MarkValidationErr(err error) {
	f.submitting = false
	f.err = err
}

// ProbeTarget 推导 Ctrl+T 探测使用的目标规格（编辑态优先使用 NodeID，新建态拼装 user@endpoint）。
func (f *NodeForm) ProbeTarget() string {
	nodeID := strings.TrimSpace(f.values[NodeFieldID])
	if f.isEdit && nodeID != "" {
		return nodeID
	}
	ep := normalizeEndpointInput(f.values[NodeFieldEndpoint])
	if ep == "" {
		return nodeID
	}
	user := strings.TrimSpace(f.values[NodeFieldUser])
	if user != "" {
		return user + "@" + ep
	}
	return ep
}

// HandleKey 处理单个按键事件并返回模态跃迁结果。
func (f *NodeForm) HandleKey(msg tea.KeyPressMsg) ModalOutcome {
	if !f.active {
		return ModalNone
	}
	switch msg.String() {
	case "esc":
		f.Close()
		return ModalCanceled
	case "ctrl+t":
		if !f.probing {
			f.probing = true
			f.err = nil
			return ModalProbeRequested
		}
		return ModalNone
	case "tab", "down":
		f.moveFocus(1)
		return ModalNone
	case "shift+tab", "up":
		f.moveFocus(-1)
		return ModalNone
	case "left":
		f.cycleOption(-1)
		return ModalNone
	case "right":
		f.cycleOption(1)
		return ModalNone
	case "enter", "ctrl+s":
		if f.submitting {
			return ModalNone
		}
		return ModalSubmitted
	default:
		f.editFocusedField(msg)
		return ModalNone
	}
}

func (f *NodeForm) moveFocus(delta int) {
	next := (int(f.focus) + delta + NodeFormFieldCount) % NodeFormFieldCount
	f.focus = NodeFormField(next)
}

func (f *NodeForm) cycleOption(delta int) {
	switch f.focus {
	case NodeFieldAuthMode:
		opts := authModeOptions()
		f.authIdx = (f.authIdx + delta + len(opts)) % len(opts)
		f.values[NodeFieldAuthMode] = opts[f.authIdx]
		f.err = nil
	case NodeFieldPrivilege:
		opts := privilegeOptions()
		f.privIdx = (f.privIdx + delta + len(opts)) % len(opts)
		f.values[NodeFieldPrivilege] = opts[f.privIdx]
		f.err = nil
	}
}

func (f *NodeForm) editFocusedField(msg tea.KeyPressMsg) {
	if f.focus == NodeFieldAuthMode || f.focus == NodeFieldPrivilege {
		if msg.Code == tea.KeySpace || msg.Text == " " {
			f.cycleOption(1)
		}
		return
	}
	if f.isEdit && f.focus == NodeFieldID {
		return
	}
	updated, changed := EditRuneText(f.values[f.focus], msg, maxFormFieldRunes)
	if changed {
		f.values[f.focus] = updated
		f.err = nil
	}
}
