package execution

import (
	"cmp"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const commandPlanDomainTag = "xops.execution.command_plan.v1"

//xops:opaque
//xops:failclosed
type PlanKind uint8

const (
	PlanKindInvalid PlanKind = iota
	PlanKindCommand
	PlanKindScript
)

func ParsePlanKind(raw string) (PlanKind, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "command":
			return PlanKindCommand, nil
		case "script":
			return PlanKindScript, nil
		}
	}
	return PlanKindInvalid, fmt.Errorf("%w: invalid plan_kind: %s", ErrInvalidPlanKind, raw)
}

func (k PlanKind) IsValid() bool { return k == PlanKindCommand || k == PlanKindScript }

func (k PlanKind) IsZero() bool { return k == PlanKindInvalid }

func (k PlanKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "command", "script")
}

func (k PlanKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidPlanKind, uint8(k))
}

func (k PlanKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *PlanKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, PlanKindInvalid, text, ParsePlanKind)
}

type envEntry struct{ key, value string }

type CommandPlanSpec struct {
	Kind           PlanKind
	Profile        LaunchProfile
	Command        string
	Argv           []string
	WorkDir        algebraic.Option[pathalg.RemotePath]
	Env            map[string]string
	Timeout        algebraic.Option[algebraic.Duration]
	MaxOutputBytes algebraic.Option[uint64]
	PTY            bool
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type CommandPlan struct {
	kind           PlanKind
	profile        LaunchProfile
	command        string
	argv           []string
	workDir        algebraic.Option[pathalg.RemotePath]
	env            []envEntry
	timeout        algebraic.Option[algebraic.Duration]
	maxOutputBytes uint64
	pty            bool
	valid          bool
}

func NewCommandPlan(spec CommandPlanSpec) (CommandPlan, error) {
	if err := validateCommandPlanHeader(spec); err != nil {
		return CommandPlan{}, err
	}
	argv, env, maxOut, err := validateCommandBodyFields(spec.Kind, spec.Command, spec.Argv, spec.Env, spec.MaxOutputBytes)
	if err != nil {
		return CommandPlan{}, err
	}
	p := CommandPlan{
		kind: spec.Kind, profile: spec.Profile, command: spec.Command, argv: argv,
		workDir: spec.WorkDir, env: env, timeout: spec.Timeout, maxOutputBytes: maxOut,
		pty: spec.PTY, valid: true,
	}
	if _, err := p.RenderCommand(); err != nil {
		return CommandPlan{}, err
	}
	if err := p.validateScriptStdin(); err != nil {
		return CommandPlan{}, err
	}
	return p, nil
}

func validateCommandBodyFields(kind PlanKind, cmd string, rawArgv []string, rawEnv map[string]string, maxOutOpt algebraic.Option[uint64]) ([]string, []envEntry, uint64, error) {
	argv, err := validateCommandPayload(kind, cmd, rawArgv)
	if err != nil {
		return nil, nil, 0, err
	}
	env, err := canonicalizeEnvMap(rawEnv)
	if err != nil {
		return nil, nil, 0, err
	}
	maxOut, err := resolveMaxOutputBytes(maxOutOpt)
	if err != nil {
		return nil, nil, 0, err
	}
	return argv, env, maxOut, nil
}

func validateCommandPlanHeader(spec CommandPlanSpec) error {
	if err := validateCommandIntentHeader(spec.Kind, spec.PTY, spec.WorkDir, spec.Timeout); err != nil {
		return err
	}
	switch {
	case !spec.Profile.IsValid():
		return fmt.Errorf("%w: %w", ErrInvalidCommandPlan, ErrInvalidLaunchProfile)
	case spec.Kind == PlanKindScript && (spec.Profile.Interpreter() == InterpreterCmd || (spec.Profile.Interpreter() == InterpreterServer && spec.Profile.Dialect() == DialectCmd)):
		return domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionCmdScriptUnsupported)
	case spec.Kind == PlanKindScript && spec.Profile.Interpreter() == InterpreterServer:
		return domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionScriptInterpreter)
	case spec.Kind == PlanKindScript && spec.Profile.Interpreter().IsCshFamily() && len(spec.Argv) > 0:
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, spec.Profile.Dialect().String(), spec.Profile.Interpreter().String())
	}
	return nil
}

func optRemotePathStr(opt algebraic.Option[pathalg.RemotePath]) string {
	if wd, ok := opt.Get(); ok {
		return wd.String()
	}
	return ""
}

func validateCommandIntentHeader(kind PlanKind, pty bool, wdOpt algebraic.Option[pathalg.RemotePath], timeoutOpt algebraic.Option[algebraic.Duration]) error {
	if !kind.IsValid() {
		return fmt.Errorf("%w: %w", ErrInvalidCommandPlan, ErrInvalidPlanKind)
	}
	if kind == PlanKindScript && pty {
		return fmt.Errorf("%w: script plan delivers body via stdin and cannot enable PTY", ErrUnsupportedExecutionCombination)
	}
	if wd, ok := wdOpt.Get(); ok && !wd.IsValid() {
		return fmt.Errorf("%w: work_dir is invalid", ErrInvalidCommandPlan)
	}
	if d, ok := timeoutOpt.Get(); ok && !d.IsPositive() {
		return fmt.Errorf("%w: timeout must be positive", ErrInvalidCommandPlan)
	}
	return nil
}

func validateCommandPayload(kind PlanKind, cmd string, rawArgv []string) ([]string, error) {
	if kind == PlanKindScript {
		return validateScriptPayload(cmd, rawArgv)
	}
	hasCmd, hasArgv := cmd != "", len(rawArgv) > 0
	if hasCmd == hasArgv {
		return nil, fmt.Errorf("%w: exactly one of command, argv must be specified", ErrInvalidCommandPlan)
	}
	if hasCmd {
		if err := validateCommandText(cmd); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if rawArgv[0] == "" {
		return nil, fmt.Errorf("%w: argv[0] must not be empty", ErrInvalidCommandPlan)
	}
	return cloneAndValidateArgv(rawArgv)
}

func validateScriptPayload(script string, rawArgv []string) ([]string, error) {
	if script == "" {
		return nil, fmt.Errorf("%w: command is required", ErrInvalidCommandPlan)
	}
	if err := validateCommandText(script); err != nil {
		return nil, err
	}
	if len(rawArgv) == 0 {
		return nil, nil
	}
	return cloneAndValidateArgv(rawArgv)
}

func validateCommandText(cmd string) error {
	if len(cmd) > maxCommandBytes || hasForbiddenCommandText(cmd) {
		return fmt.Errorf("%w: command is too long or contains invalid UTF-8 or control characters", ErrInvalidCommandPlan)
	}
	return nil
}

func cloneAndValidateArgv(rawArgv []string) ([]string, error) {
	if len(rawArgv) > maxArgvCount {
		return nil, fmt.Errorf("%w: argv count %d exceeds limit %d", ErrInvalidCommandPlan, len(rawArgv), maxArgvCount)
	}
	out := make([]string, len(rawArgv))
	for i, arg := range rawArgv {
		if len(arg) > maxArgBytes || hasForbiddenCommandText(arg) {
			return nil, fmt.Errorf("%w: argv[%d] is invalid", ErrInvalidCommandPlan, i)
		}
		out[i] = arg
	}
	return out, nil
}

func canonicalizeEnvMap(raw map[string]string) ([]envEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxEnvCount {
		return nil, fmt.Errorf("%w: env count %d exceeds limit %d", ErrInvalidEnvVar, len(raw), maxEnvCount)
	}
	out := make([]envEntry, 0, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		v := raw[k]
		if !isValidEnvKey(k) {
			return nil, fmt.Errorf("%w: invalid env: %s", ErrInvalidEnvVar, k)
		}
		if len(v) > maxEnvValBytes || hasForbiddenStrictText(v) {
			return nil, fmt.Errorf("%w: %s is too long or contains invalid UTF-8 or control characters", ErrInvalidEnvVar, k)
		}
		out = append(out, envEntry{key: k, value: v})
	}
	return out, nil
}

func resolveMaxOutputBytes(opt algebraic.Option[uint64]) (uint64, error) {
	v, ok := opt.Get()
	if !ok {
		return DefaultMaxOutputBytes, nil
	}
	if v == 0 || v > MaxAllowedOutputBytes {
		return 0, fmt.Errorf("%w: max_output_bytes value %d is out of range [1, %d]", ErrInvalidCommandPlan, v, MaxAllowedOutputBytes)
	}
	return v, nil
}

func (p CommandPlan) IsValid() bool {
	payloadOK := (p.command != "") != (len(p.argv) > 0)
	if p.kind == PlanKindScript {
		payloadOK = p.command != ""
	}
	cshArgsOK := p.kind != PlanKindScript || !p.profile.Interpreter().IsCshFamily() || len(p.argv) == 0
	return p.valid && p.kind.IsValid() && p.profile.IsValid() && p.maxOutputBytes > 0 && payloadOK && cshArgsOK
}

func (p CommandPlan) IsZero() bool { return !p.IsValid() }

func (p CommandPlan) Kind() PlanKind {
	if !p.IsValid() {
		return PlanKindInvalid
	}
	return p.kind
}

func (p CommandPlan) Profile() LaunchProfile { return p.profile }

func (p CommandPlan) Command() string { return p.command }

func (p CommandPlan) Argv() []string { return slices.Clone(p.argv) }

func (p CommandPlan) WorkDir() algebraic.Option[pathalg.RemotePath] { return p.workDir }

func (p CommandPlan) Timeout() algebraic.Option[algebraic.Duration] { return p.timeout }

func (p CommandPlan) MaxOutputBytes() uint64 { return p.maxOutputBytes }

func (p CommandPlan) PTY() bool { return p.valid && p.pty }

func (p CommandPlan) Env() map[string]string {
	if !p.IsValid() {
		return nil
	}
	return cloneEnvEntries(p.env)
}

func cloneEnvEntries(entries []envEntry) map[string]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, kv := range entries {
		out[kv.key] = kv.value
	}
	return out
}

func (p CommandPlan) EnvValue(key string) (string, bool) {
	if !p.IsValid() || len(p.env) == 0 {
		return "", false
	}
	idx, ok := slices.BinarySearchFunc(p.env, key, func(item envEntry, target string) int {
		return cmp.Compare(item.key, target)
	})
	if !ok {
		return "", false
	}
	return p.env[idx].value, true
}

func (p CommandPlan) WithOuterDialect(d LaunchDialect) (CommandPlan, error) {
	if !p.IsValid() {
		return CommandPlan{}, ErrInvalidCommandPlan
	}
	if !d.IsValid() {
		return CommandPlan{}, fmt.Errorf("%w: %w", ErrInvalidCommandPlan, ErrInvalidLaunchDialect)
	}
	if p.kind == PlanKindScript && d == DialectCmd && !p.profile.Interpreter().IsPowerShell() {
		return CommandPlan{}, domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionCmdScriptUnsupported)
	}
	prof, err := NewLaunchProfile(LaunchProfileSpec{
		Dialect:     algebraic.Some(d),
		Interpreter: p.profile.Interpreter(),
		Login:       p.profile.LoginMode(),
	})
	if err != nil {
		return CommandPlan{}, err
	}
	return NewCommandPlan(CommandPlanSpec{
		Kind:           p.kind,
		Profile:        prof,
		Command:        p.command,
		Argv:           p.Argv(),
		WorkDir:        p.workDir,
		Env:            p.Env(),
		Timeout:        p.timeout,
		MaxOutputBytes: algebraic.Some(p.maxOutputBytes),
		PTY:            p.pty,
	})
}

func (p CommandPlan) RedactedSummary() string { return redactCommandSummary(p) }

func (p CommandPlan) AuditCommandPayload() string {
	if !p.IsValid() {
		return ""
	}
	return formatAuditCommandPayload(p.kind, p.command, p.argv, optRemotePathStr(p.workDir), p.env, p.pty)
}

func (p CommandPlan) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.IsValid() {
		return ErrInvalidCommandPlan
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(commandPlanDomainTag)
	enc.writeUint8(uint8(p.kind))
	if enc.err == nil {
		enc.fail(p.profile.WriteCanonical(w))
	}
	enc.writeCommandTail(p.command, p.argv, p.workDir, p.env, p.timeout, p.maxOutputBytes, p.pty)
	return enc.err
}

func (e *canonicalEncoder) writeCommandTail(
	cmd string,
	argv []string,
	wdOpt algebraic.Option[pathalg.RemotePath],
	env []envEntry,
	toOpt algebraic.Option[algebraic.Duration],
	maxOut uint64,
	pty bool,
) {
	e.writeString(cmd)
	e.writeStrings(argv)
	if wd, ok := wdOpt.Get(); ok {
		e.writeUint8(1)
		e.writeString(wd.String())
	} else {
		e.writeUint8(0)
	}
	e.writeUint64(uint64(len(env)))
	for _, kv := range env {
		e.writeString(kv.key)
		e.writeString(kv.value)
	}
	if d, ok := toOpt.Get(); ok {
		e.writeUint8(1)
		e.writeInt64(int64(d.Std()))
	} else {
		e.writeUint8(0)
	}
	e.writeUint64(maxOut)
	e.writeBool(pty)
}

func (p CommandPlan) Digest() (security.Digest, error) { return digestCanonical(p.WriteCanonical) }

func (p CommandPlan) CanonicalJSON() ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidCommandPlan
	}
	return jsonv2.Marshal(p, jsonv2.Deterministic(true))
}

func (p CommandPlan) Equal(other CommandPlan) bool {
	if !p.IsValid() || !other.IsValid() {
		return false
	}
	wdA, okA := p.workDir.Get()
	wdB, okB := other.workDir.Get()
	toA, tokA := p.timeout.Get()
	toB, tokB := other.timeout.Get()
	return p.kind == other.kind && p.profile.Equal(other.profile) &&
		p.command == other.command && slices.Equal(p.argv, other.argv) &&
		okA == okB && (!okA || wdA.Equal(wdB)) &&
		slices.Equal(p.env, other.env) &&
		tokA == tokB && (!tokA || toA.Equal(toB)) &&
		p.maxOutputBytes == other.maxOutputBytes && p.pty == other.pty
}

type commandPlanWire struct {
	Kind           algebraic.Option[PlanKind]           `json:"kind"`
	Profile        algebraic.Option[LaunchProfile]      `json:"profile"`
	Command        string                               `json:"command,omitzero"`
	Argv           []string                             `json:"argv,omitzero"`
	WorkDir        algebraic.Option[pathalg.RemotePath] `json:"work_dir,omitzero"`
	Env            map[string]string                    `json:"env,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration] `json:"timeout,omitzero"`
	MaxOutputBytes algebraic.Option[uint64]             `json:"max_output_bytes"`
	PTY            bool                                 `json:"pty,omitzero"`
}

func (p CommandPlan) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.IsValid() {
		return ErrInvalidCommandPlan
	}
	return jsonv2.MarshalEncode(enc, commandPlanWire{
		Kind: algebraic.Some(p.kind), Profile: algebraic.Some(p.profile),
		Command: p.command, Argv: p.argv, WorkDir: p.workDir, Env: p.Env(),
		Timeout: p.timeout, MaxOutputBytes: algebraic.Some(p.maxOutputBytes), PTY: p.pty,
	})
}

func (p *CommandPlan) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(p, dec, ErrInvalidCommandPlan, func(w commandPlanWire) (CommandPlan, error) {
		kind, okK := w.Kind.Get()
		profile, okP := w.Profile.Get()
		if !okK || !okP || w.MaxOutputBytes.IsNone() {
			return CommandPlan{}, fmt.Errorf("%w: missing required field kind/profile/max_output_bytes", ErrInvalidCommandPlan)
		}
		return NewCommandPlan(CommandPlanSpec{
			Kind: kind, Profile: profile, Command: w.Command, Argv: w.Argv,
			WorkDir: w.WorkDir, Env: w.Env, Timeout: w.Timeout,
			MaxOutputBytes: w.MaxOutputBytes, PTY: w.PTY,
		})
	})
}
