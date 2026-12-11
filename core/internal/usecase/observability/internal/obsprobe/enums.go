package obsprobe

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func appendEnumText(b []byte, valid bool, s string, err error) ([]byte, error) {
	if !valid {
		return nil, err
	}
	return append(b, s...), nil
}
func unmarshalEnum[T any](dst *T, zero T, text []byte, parse func(string) (T, error)) error {
	if dst == nil {
		return ports.ErrNilReceiver
	}
	v, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = v
	return nil
}
func parseEnumTable[T ~uint8](raw string, names []string, baseErr error) (T, error) {
	if idx := slices.Index(names[1:], raw); idx >= 0 {
		return T(idx + 1), nil
	}
	return 0, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}
func enumTableName(idx uint8, names []string) string {
	if int(idx) > 0 && int(idx) < len(names) {
		return names[idx]
	}
	return "invalid"
}

type (
	//xops:opaque
	//xops:failclosed
	LogTargetKind uint8
	//xops:opaque
	//xops:failclosed
	ProcessSortBy uint8
	//xops:opaque
	//xops:failclosed
	GUIActionKind uint8
	//xops:opaque
	//xops:failclosed
	ScrollDirection uint8
	//xops:opaque
	//xops:failclosed
	GUISessionKind uint8
)

const (
	LogTargetInvalid LogTargetKind = iota
	LogTargetFile
	LogTargetDocker
	ProcessSortInvalid     ProcessSortBy   = 0
	ProcessSortCPU         ProcessSortBy   = 1
	ProcessSortMem         ProcessSortBy   = 2
	GUIActionInvalid       GUIActionKind   = 0
	GUIActionScreenshot    GUIActionKind   = 1
	GUIActionClick         GUIActionKind   = 2
	GUIActionDoubleClick   GUIActionKind   = 3
	GUIActionRightClick    GUIActionKind   = 4
	GUIActionMove          GUIActionKind   = 5
	GUIActionDrag          GUIActionKind   = 6
	GUIActionScroll        GUIActionKind   = 7
	GUIActionType          GUIActionKind   = 8
	GUIActionKey           GUIActionKind   = 9
	ScrollDirectionInvalid ScrollDirection = 0
	ScrollUp               ScrollDirection = 1
	ScrollDown             ScrollDirection = 2
	ScrollLeft             ScrollDirection = 3
	ScrollRight            ScrollDirection = 4
	GUISessionInvalid      GUISessionKind  = 0
	GUISessionX11          GUISessionKind  = 1
	GUISessionVNC          GUISessionKind  = 2
)

func logTargetNames() []string   { return []string{"invalid", "file", "docker"} }
func processSortNames() []string { return []string{"invalid", "cpu", "mem"} }
func guiActionNames() []string {
	return []string{"invalid", "screenshot", "click", "double_click", "right_click", "move", "drag", "scroll", "type", "key"}
}
func scrollDirNames() []string  { return []string{"invalid", "up", "down", "left", "right"} }
func guiSessionNames() []string { return []string{"invalid", "x11", "vnc"} }

func ParseLogTargetKind(raw string) (LogTargetKind, error) {
	return parseEnumTable[LogTargetKind](raw, logTargetNames(), ErrInvalidLogTarget)
}

func ParseProcessSortBy(raw string) (ProcessSortBy, error) {
	return parseEnumTable[ProcessSortBy](raw, processSortNames(), ErrInvalidRequest)
}

func ParseGUIActionKind(raw string) (GUIActionKind, error) {
	return parseEnumTable[GUIActionKind](raw, guiActionNames(), ErrInvalidGUIInput)
}

func ParseScrollDirection(raw string) (ScrollDirection, error) {
	return parseEnumTable[ScrollDirection](raw, scrollDirNames(), ErrInvalidGUIInput)
}

func ParseGUISessionKind(raw string) (GUISessionKind, error) {
	return parseEnumTable[GUISessionKind](raw, guiSessionNames(), ErrInvalidGUIInput)
}
func (k LogTargetKind) IsValid() bool  { return k == LogTargetFile || k == LogTargetDocker }
func (k LogTargetKind) IsZero() bool   { return !k.IsValid() }
func (k LogTargetKind) String() string { return enumTableName(uint8(k), logTargetNames()) }
func (k LogTargetKind) AppendText(b []byte) ([]byte, error) {
	return appendEnumText(b, k.IsValid(), k.String(), ErrInvalidLogTarget)
}
func (k LogTargetKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *LogTargetKind) UnmarshalText(t []byte) error {
	return unmarshalEnum(k, 0, t, ParseLogTargetKind)
}
func (s ProcessSortBy) IsValid() bool  { return s == ProcessSortCPU || s == ProcessSortMem }
func (s ProcessSortBy) IsZero() bool   { return !s.IsValid() }
func (s ProcessSortBy) String() string { return enumTableName(uint8(s), processSortNames()) }
func (s ProcessSortBy) AppendText(b []byte) ([]byte, error) {
	return appendEnumText(b, s.IsValid(), s.String(), ErrInvalidRequest)
}
func (s ProcessSortBy) MarshalText() ([]byte, error) { return s.AppendText(nil) }
func (s *ProcessSortBy) UnmarshalText(t []byte) error {
	return unmarshalEnum(s, 0, t, ParseProcessSortBy)
}
func (k GUIActionKind) IsValid() bool  { return k >= GUIActionScreenshot && k <= GUIActionKey }
func (k GUIActionKind) IsZero() bool   { return !k.IsValid() }
func (k GUIActionKind) String() string { return enumTableName(uint8(k), guiActionNames()) }
func (k GUIActionKind) AppendText(b []byte) ([]byte, error) {
	return appendEnumText(b, k.IsValid(), k.String(), ErrInvalidGUIInput)
}
func (k GUIActionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *GUIActionKind) UnmarshalText(t []byte) error {
	return unmarshalEnum(k, 0, t, ParseGUIActionKind)
}
func (d ScrollDirection) IsValid() bool  { return d >= ScrollUp && d <= ScrollRight }
func (d ScrollDirection) IsZero() bool   { return !d.IsValid() }
func (d ScrollDirection) String() string { return enumTableName(uint8(d), scrollDirNames()) }
func (d ScrollDirection) AppendText(b []byte) ([]byte, error) {
	return appendEnumText(b, d.IsValid(), d.String(), ErrInvalidGUIInput)
}
func (d ScrollDirection) MarshalText() ([]byte, error) { return d.AppendText(nil) }
func (d *ScrollDirection) UnmarshalText(t []byte) error {
	return unmarshalEnum(d, 0, t, ParseScrollDirection)
}
func (k GUISessionKind) IsValid() bool  { return k == GUISessionX11 || k == GUISessionVNC }
func (k GUISessionKind) IsZero() bool   { return !k.IsValid() }
func (k GUISessionKind) String() string { return enumTableName(uint8(k), guiSessionNames()) }
func (k GUISessionKind) AppendText(b []byte) ([]byte, error) {
	return appendEnumText(b, k.IsValid(), k.String(), ErrInvalidGUIInput)
}
func (k GUISessionKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *GUISessionKind) UnmarshalText(t []byte) error {
	return unmarshalEnum(k, 0, t, ParseGUISessionKind)
}

//xops:opaque
//xops:failclosed
type LogTarget struct {
	kind      LogTargetKind
	filePath  pathalg.RemotePath
	container string
	valid     bool
}

func NewFileLogTarget(p pathalg.RemotePath) (LogTarget, error) {
	if !p.IsValid() || !p.IsAbs() {
		return LogTarget{}, domi18n.EF(ErrInvalidLogTarget, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "file_path"))
	}
	return LogTarget{kind: LogTargetFile, filePath: p, valid: true}, nil
}

func NewDockerLogTarget(container string) (LogTarget, error) {
	if !IsValidDockerContainerName(container) {
		return LogTarget{}, domi18n.EF(ErrInvalidLogTarget, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "container"), domi18n.BoundStr("value", container))
	}
	return LogTarget{kind: LogTargetDocker, container: container, valid: true}, nil
}
func (t LogTarget) IsValid() bool {
	if !t.valid || !t.kind.IsValid() {
		return false
	}
	if t.kind == LogTargetFile {
		return t.filePath.IsValid() && t.filePath.IsAbs()
	}
	return IsValidDockerContainerName(t.container)
}
func (t LogTarget) IsZero() bool { return !t.IsValid() }
func (t LogTarget) Kind() LogTargetKind {
	if !t.IsValid() {
		return LogTargetInvalid
	}
	return t.kind
}
func (t LogTarget) FilePath() pathalg.RemotePath { return t.filePath }
func (t LogTarget) Container() string            { return t.container }
