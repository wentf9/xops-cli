package legacyschema

import "github.com/wentf9/xops-cli/core/domain/algebraic"

//xops:failclosed
type LegacyPlaybookOnError string

const (
	PlaybookOnErrorInvalid  LegacyPlaybookOnError = ""
	PlaybookOnErrorStop     LegacyPlaybookOnError = "stop"
	PlaybookOnErrorContinue LegacyPlaybookOnError = "continue"
	PlaybookOnErrorAbortAll LegacyPlaybookOnError = "abort_all"
)

func (e LegacyPlaybookOnError) IsValid() bool {
	switch e {
	case PlaybookOnErrorStop, PlaybookOnErrorContinue, PlaybookOnErrorAbortAll:
		return true
	default:
		return false
	}
}

//xops:failclosed
type LegacyPlaybookStepKind uint8

const (
	StepKindInvalid LegacyPlaybookStepKind = iota
	StepKindShell
	StepKindScript
	StepKindCopy
	StepKindEnsure
	StepKindTemplate
)

func (k LegacyPlaybookStepKind) IsValid() bool {
	return k >= StepKindShell && k <= StepKindTemplate
}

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

type LegacyPlaybookTargets struct {
	Tags  []string
	Nodes []string
	Hosts []string
}

func (t LegacyPlaybookTargets) HasAny() bool {
	return len(t.Tags) > 0 || len(t.Nodes) > 0 || len(t.Hosts) > 0
}

type LegacyPlaybookSettings struct {
	Concurrency uint
	Sudo        bool
	OnError     LegacyPlaybookOnError
	Timeout     algebraic.Option[algebraic.Duration]
	Execution   *LegacyExecutionConfig
}

type LegacyPlaybookCopySpec struct {
	Src  string
	Dest string
	Mode string
}

type LegacyPlaybookEnsureSpec struct {
	Check  string
	Action string
}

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

func (p LegacyPlaybook) HasUnknownFields() bool {
	return len(p.UnknownFields) > 0
}
