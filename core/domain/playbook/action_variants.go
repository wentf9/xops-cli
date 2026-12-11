package playbook

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

//xops:opaque
//xops:failclosed
type StepActionKind uint8

const (
	StepActionKindInvalid StepActionKind = iota
	StepActionKindShell
	StepActionKindScript
	StepActionKindCopy
	StepActionKindTemplate
	StepActionKindEnsure
)

func ParseStepActionKind(raw string) (StepActionKind, error) {
	return parseEnumByName(raw, StepActionKindShell, StepActionKindEnsure, StepActionKindInvalid, StepActionKind.String, ErrInvalidStepAction)
}

func AllowedStepActionKinds() []string {
	return []string{"shell", "script", "copy", "template", "ensure"}
}

func (k StepActionKind) IsValid() bool { return k >= StepActionKindShell && k <= StepActionKindEnsure }
func (k StepActionKind) IsZero() bool  { return k == StepActionKindInvalid }
func (k StepActionKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "shell", "script", "copy", "template", "ensure")
}
func (k StepActionKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidStepAction)
}
func (k StepActionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *StepActionKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, StepActionKindInvalid, text, ParseStepActionKind)
}

type sealedStepActionMixin struct{}

func (*sealedStepActionMixin) sealedStepAction() {}

//xops:failclosed
type StepAction interface {
	sealedStepAction()
	Kind() StepActionKind
	IsValid() bool
}

type (
	StepShellSpec struct {
		Command   string
		Profile   algebraic.Option[execution.LaunchProfile]
		WorkDir   algebraic.Option[pathalg.RemotePath]
		Env       map[string]string
		Timeout   algebraic.Option[algebraic.Duration]
		Privilege algebraic.Option[inventory.PrivilegePolicy]
	}
	StepScriptSpec struct {
		Source        pathalg.LocalSourcePath
		SymlinkPolicy pathalg.SymlinkPolicy
		Args          []string
		Profile       algebraic.Option[execution.LaunchProfile]
		WorkDir       algebraic.Option[pathalg.RemotePath]
		Env           map[string]string
		Timeout       algebraic.Option[algebraic.Duration]
		Privilege     algebraic.Option[inventory.PrivilegePolicy]
	}
	StepCopySpec struct {
		Source        pathalg.LocalSourcePath
		SymlinkPolicy pathalg.SymlinkPolicy
		Dest          pathalg.RemotePath
		Mode          algebraic.Option[FileMode]
		Overwrite     bool
		Atomic        bool
	}
	StepTemplateSpec struct {
		Source        pathalg.LocalSourcePath
		SymlinkPolicy pathalg.SymlinkPolicy
		Dest          pathalg.RemotePath
		Vars          map[string]string
		Mode          algebraic.Option[FileMode]
		Overwrite     bool
		Atomic        bool
	}
	StepEnsureSpec struct {
		Check      StepAction
		Action     StepAction
		MaxRetries uint8
	}
)

type (
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	StepShell struct {
		sealedStepActionMixin //xops:hash-exclude:零字节封闭和类型混入标记
		command               string
		profile               algebraic.Option[execution.LaunchProfile]
		workDir               algebraic.Option[pathalg.RemotePath]
		env                   []kvEntry
		timeout               algebraic.Option[algebraic.Duration]
		privilege             algebraic.Option[inventory.PrivilegePolicy]
		valid                 bool
	}
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	StepScript struct {
		sealedStepActionMixin //xops:hash-exclude:零字节封闭和类型混入标记
		source                pathalg.LocalSourcePath
		symlinkPolicy         pathalg.SymlinkPolicy
		args                  []string
		profile               algebraic.Option[execution.LaunchProfile]
		workDir               algebraic.Option[pathalg.RemotePath]
		env                   []kvEntry
		timeout               algebraic.Option[algebraic.Duration]
		privilege             algebraic.Option[inventory.PrivilegePolicy]
		valid                 bool
	}
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	StepCopy struct {
		sealedStepActionMixin //xops:hash-exclude:零字节封闭和类型混入标记
		source                pathalg.LocalSourcePath
		symlinkPolicy         pathalg.SymlinkPolicy
		dest                  pathalg.RemotePath
		mode                  algebraic.Option[FileMode]
		overwrite             bool
		atomic                bool
		valid                 bool
	}
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	StepTemplate struct {
		sealedStepActionMixin //xops:hash-exclude:零字节封闭和类型混入标记
		source                pathalg.LocalSourcePath
		symlinkPolicy         pathalg.SymlinkPolicy
		dest                  pathalg.RemotePath
		vars                  []kvEntry
		mode                  algebraic.Option[FileMode]
		overwrite             bool
		atomic                bool
		valid                 bool
	}
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	StepEnsure struct {
		sealedStepActionMixin //xops:hash-exclude:零字节封闭和类型混入标记
		check                 StepAction
		action                StepAction
		maxRetries            uint8
		valid                 bool
	}
)

func (s *StepShell) IsValid() bool {
	return s != nil && s.valid && s.command != "" && isOptPrivilegeValid(s.privilege)
}
func (s *StepShell) Kind() StepActionKind { return ak(s.IsValid(), StepActionKindShell) }
func (s *StepShell) val() StepShell {
	if !s.IsValid() {
		return StepShell{}
	}
	return *s
}
func (s *StepShell) Command() string                                    { return s.val().command }
func (s *StepShell) Profile() algebraic.Option[execution.LaunchProfile] { return s.val().profile }
func (s *StepShell) WorkDir() algebraic.Option[pathalg.RemotePath]      { return s.val().workDir }
func (s *StepShell) Env() map[string]string                             { return kvSliceToMap(s.val().env) }
func (s *StepShell) Timeout() algebraic.Option[algebraic.Duration]      { return s.val().timeout }
func (s *StepShell) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return s.val().privilege
}

func (s *StepScript) IsValid() bool {
	return s != nil && s.valid && s.source.IsValid() && s.symlinkPolicy.IsValid() && isOptPrivilegeValid(s.privilege)
}
func (s *StepScript) Kind() StepActionKind { return ak(s.IsValid(), StepActionKindScript) }
func (s *StepScript) val() StepScript {
	if !s.IsValid() {
		return StepScript{}
	}
	return *s
}
func (s *StepScript) Source() pathalg.LocalSourcePath                    { return s.val().source }
func (s *StepScript) SymlinkPolicy() pathalg.SymlinkPolicy               { return s.val().symlinkPolicy }
func (s *StepScript) Args() []string                                     { return slices.Clone(s.val().args) }
func (s *StepScript) Profile() algebraic.Option[execution.LaunchProfile] { return s.val().profile }
func (s *StepScript) WorkDir() algebraic.Option[pathalg.RemotePath]      { return s.val().workDir }
func (s *StepScript) Env() map[string]string                             { return kvSliceToMap(s.val().env) }
func (s *StepScript) Timeout() algebraic.Option[algebraic.Duration]      { return s.val().timeout }
func (s *StepScript) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return s.val().privilege
}

func (s *StepCopy) IsValid() bool {
	return s != nil && s.valid && s.source.IsValid() && s.symlinkPolicy.IsValid() && s.dest.IsValid()
}
func (s *StepCopy) Kind() StepActionKind { return ak(s.IsValid(), StepActionKindCopy) }
func (s *StepCopy) val() StepCopy {
	if !s.IsValid() {
		return StepCopy{}
	}
	return *s
}
func (s *StepCopy) Source() pathalg.LocalSourcePath      { return s.val().source }
func (s *StepCopy) SymlinkPolicy() pathalg.SymlinkPolicy { return s.val().symlinkPolicy }
func (s *StepCopy) Dest() pathalg.RemotePath             { return s.val().dest }
func (s *StepCopy) Mode() algebraic.Option[FileMode]     { return s.val().mode }
func (s *StepCopy) Overwrite() bool                      { return s.IsValid() && s.overwrite }
func (s *StepCopy) Atomic() bool                         { return s.IsValid() && s.atomic }

func (s *StepTemplate) IsValid() bool {
	return s != nil && s.valid && s.source.IsValid() && s.symlinkPolicy.IsValid() && s.dest.IsValid()
}
func (s *StepTemplate) Kind() StepActionKind { return ak(s.IsValid(), StepActionKindTemplate) }
func (s *StepTemplate) val() StepTemplate {
	if !s.IsValid() {
		return StepTemplate{}
	}
	return *s
}
func (s *StepTemplate) Source() pathalg.LocalSourcePath      { return s.val().source }
func (s *StepTemplate) SymlinkPolicy() pathalg.SymlinkPolicy { return s.val().symlinkPolicy }
func (s *StepTemplate) Dest() pathalg.RemotePath             { return s.val().dest }
func (s *StepTemplate) Vars() map[string]string              { return kvSliceToMap(s.val().vars) }
func (s *StepTemplate) Mode() algebraic.Option[FileMode]     { return s.val().mode }
func (s *StepTemplate) Overwrite() bool                      { return s.IsValid() && s.overwrite }
func (s *StepTemplate) Atomic() bool                         { return s.IsValid() && s.atomic }

func (s *StepEnsure) IsValid() bool {
	return s != nil && s.valid && s.check != nil && s.check.IsValid() && s.action != nil && s.action.IsValid() && s.maxRetries <= MaxEnsureRetries
}
func (s *StepEnsure) Kind() StepActionKind { return ak(s.IsValid(), StepActionKindEnsure) }
func (s *StepEnsure) val() StepEnsure {
	if !s.IsValid() {
		return StepEnsure{}
	}
	return *s
}
func (s *StepEnsure) Check() StepAction  { return mustCloneValidAction(s.val().check) }
func (s *StepEnsure) Action() StepAction { return mustCloneValidAction(s.val().action) }
func (s *StepEnsure) MaxRetries() uint8  { return s.val().maxRetries }

func ak(ok bool, k StepActionKind) StepActionKind {
	if !ok {
		return StepActionKindInvalid
	}
	return k
}

func isOptPrivilegeValid(priv algebraic.Option[inventory.PrivilegePolicy]) bool {
	pr, ok := priv.Get()
	return !ok || pr.IsValid()
}
