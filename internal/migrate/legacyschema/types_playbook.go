package legacyschema

import "github.com/wentf9/xops-cli/core/domain/algebraic"

// LegacyPlaybookOnError 表示旧版 Playbook 全局失败处理策略
// （核验自 feat/openssh-compatibility:pkg/playbook/types.go）。
//
//xops:failclosed
type LegacyPlaybookOnError string

const (
	// PlaybookOnErrorInvalid 表示未设置或非法的旧版失败处理策略（失败关闭零值）。
	PlaybookOnErrorInvalid LegacyPlaybookOnError = ""
	// PlaybookOnErrorStop 表示当前主机停止后续步骤，其他主机不受影响（旧版默认）。
	PlaybookOnErrorStop LegacyPlaybookOnError = "stop"
	// PlaybookOnErrorContinue 表示忽略当前主机失败并继续后续步骤。
	PlaybookOnErrorContinue LegacyPlaybookOnError = "continue"
	// PlaybookOnErrorAbortAll 表示立即取消所有主机的执行。
	PlaybookOnErrorAbortAll LegacyPlaybookOnError = "abort_all"
)

// IsValid 报告旧版 on_error 取值是否有效（零值空串返回 false）。
func (e LegacyPlaybookOnError) IsValid() bool {
	switch e {
	case PlaybookOnErrorStop, PlaybookOnErrorContinue, PlaybookOnErrorAbortAll:
		return true
	default:
		return false
	}
}

// LegacyPlaybookStepKind 表示旧版 Playbook 步骤动作类别（零值 StepKindInvalid 失败关闭）。
//
//xops:failclosed
type LegacyPlaybookStepKind uint8

const (
	// StepKindInvalid 表示未设置或存在多个动作的无效步骤类别。
	StepKindInvalid LegacyPlaybookStepKind = iota
	// StepKindShell 表示 shell 内联命令步骤。
	StepKindShell
	// StepKindScript 表示 script 本地脚本步骤。
	StepKindScript
	// StepKindCopy 表示 copy 文件分发步骤。
	StepKindCopy
	// StepKindEnsure 表示 ensure 幂等状态收敛步骤。
	StepKindEnsure
	// StepKindTemplate 表示 template 模板渲染分发步骤。
	StepKindTemplate
)

// IsValid 报告步骤动作类别是否有效。
func (k LegacyPlaybookStepKind) IsValid() bool {
	return k >= StepKindShell && k <= StepKindTemplate
}

// String 返回步骤动作类别的规范英文名。
func (k LegacyPlaybookStepKind) String() string {
	switch k {
	case StepKindShell:
		return "shell"
	case StepKindScript:
		return "script"
	case StepKindCopy:
		return "copy"
	case StepKindEnsure:
		return "ensure"
	case StepKindTemplate:
		return "template"
	default:
		return "invalid"
	}
}

// LegacyPlaybookTargets 表示旧版 Playbook 目标选择器（tags / nodes / hosts）。
type LegacyPlaybookTargets struct {
	Tags  []string
	Nodes []string
	Hosts []string
}

// HasAny 报告目标选择器是否至少指定了 tags、nodes 或 hosts 之一。
func (t LegacyPlaybookTargets) HasAny() bool {
	return len(t.Tags) > 0 || len(t.Nodes) > 0 || len(t.Hosts) > 0
}

// LegacyPlaybookSettings 表示旧版 Playbook 顶层 settings 段。
type LegacyPlaybookSettings struct {
	Concurrency uint
	Sudo        bool
	OnError     LegacyPlaybookOnError
	Timeout     algebraic.Option[algebraic.Duration]
	Execution   *LegacyExecutionConfig
}

// LegacyPlaybookCopySpec 表示旧版 Playbook 的 copy 或 template 文件分发规格。
type LegacyPlaybookCopySpec struct {
	Src  string
	Dest string
	Mode string
}

// LegacyPlaybookEnsureSpec 表示旧版 Playbook 的 ensure 幂等收敛规格。
type LegacyPlaybookEnsureSpec struct {
	Check  string
	Action string
}

// LegacyPlaybookStep 表示旧版 Playbook 单个步骤的只读快照，完整保留原始未渲染的 {{ ... }} 文本。
type LegacyPlaybookStep struct {
	Name        string
	Shell       string
	Script      string
	Args        []string
	Copy        *LegacyPlaybookCopySpec
	Ensure      *LegacyPlaybookEnsureSpec
	Template    *LegacyPlaybookCopySpec
	Sudo        *bool
	Execution   *LegacyExecutionConfig
	Retries     int
	RetryDelay  algebraic.Option[algebraic.Duration]
	IgnoreError bool
}

// ActionKind 返回当前步骤唯一的动作类别；缺失动作或多动作冲突时失败关闭返回 StepKindInvalid。
func (s LegacyPlaybookStep) ActionKind() LegacyPlaybookStepKind {
	count := 0
	kind := StepKindInvalid
	if s.Shell != "" {
		count++
		kind = StepKindShell
	}
	if s.Script != "" {
		count++
		kind = StepKindScript
	}
	if s.Copy != nil {
		count++
		kind = StepKindCopy
	}
	if s.Ensure != nil {
		count++
		kind = StepKindEnsure
	}
	if s.Template != nil {
		count++
		kind = StepKindTemplate
	}
	if count != 1 {
		return StepKindInvalid
	}
	return kind
}

// LegacyPlaybook 表示旧版 Playbook YAML 的完整只读解码结果。
type LegacyPlaybook struct {
	Version       int
	HasVersion    bool
	Name          string
	Description   string
	Targets       LegacyPlaybookTargets
	Settings      LegacyPlaybookSettings
	Vars          map[string]string
	Steps         []LegacyPlaybookStep
	UnknownFields []UnknownField
}

// HasUnknownFields 报告解码过程中是否捕获到任何未识别字段。
func (p LegacyPlaybook) HasUnknownFields() bool {
	return len(p.UnknownFields) > 0
}
