package execution

import (
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const commandIntentDomainTag = "xops.execution.command_intent.v1"

type CommandIntentSpec struct {
	Kind           PlanKind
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
type CommandIntent struct {
	kind           PlanKind
	command        string
	argv           []string
	workDir        algebraic.Option[pathalg.RemotePath]
	env            []envEntry
	timeout        algebraic.Option[algebraic.Duration]
	maxOutputBytes uint64
	pty            bool
	valid          bool
}

func NewCommandIntent(spec CommandIntentSpec) (CommandIntent, error) {
	if err := validateCommandIntentHeader(spec.Kind, spec.PTY, spec.WorkDir, spec.Timeout); err != nil {
		return CommandIntent{}, err
	}
	argv, env, maxOut, err := validateCommandBodyFields(spec.Kind, spec.Command, spec.Argv, spec.Env, spec.MaxOutputBytes)
	if err != nil {
		return CommandIntent{}, err
	}
	return CommandIntent{kind: spec.Kind, command: spec.Command, argv: argv, workDir: spec.WorkDir, env: env, timeout: spec.Timeout, maxOutputBytes: maxOut, pty: spec.PTY, valid: true}, nil
}

func (i CommandIntent) IsValid() bool {
	payloadOK := (i.command != "") != (len(i.argv) > 0)
	if i.kind == PlanKindScript {
		payloadOK = i.command != ""
	}
	return i.valid && i.kind.IsValid() && i.maxOutputBytes > 0 && payloadOK && (i.kind != PlanKindScript || !i.pty)
}
func (i CommandIntent) IsZero() bool { return !i.IsValid() }
func (i CommandIntent) Kind() PlanKind {
	if !i.IsValid() {
		return PlanKindInvalid
	}
	return i.kind
}
func (i CommandIntent) Command() string                               { return i.command }
func (i CommandIntent) Argv() []string                                { return slices.Clone(i.argv) }
func (i CommandIntent) WorkDir() algebraic.Option[pathalg.RemotePath] { return i.workDir }
func (i CommandIntent) Timeout() algebraic.Option[algebraic.Duration] { return i.timeout }
func (i CommandIntent) MaxOutputBytes() uint64                        { return i.maxOutputBytes }
func (i CommandIntent) PTY() bool                                     { return i.valid && i.pty }
func (i CommandIntent) Env() map[string]string {
	if i.IsValid() {
		return cloneEnvEntries(i.env)
	}
	return nil
}
func (i CommandIntent) NeedsKnownDialect() bool {
	return i.IsValid() && (i.workDir.IsSome() || len(i.env) > 0 || len(i.argv) > 0 || i.kind == PlanKindScript)
}

func (i CommandIntent) Bind(prof LaunchProfile) (CommandPlan, error) {
	if !i.IsValid() {
		return CommandPlan{}, ErrInvalidCommandPlan
	}
	return NewCommandPlan(CommandPlanSpec{
		Kind:           i.kind,
		Profile:        prof,
		Command:        i.command,
		Argv:           i.Argv(),
		WorkDir:        i.workDir,
		Env:            i.Env(),
		Timeout:        i.timeout,
		MaxOutputBytes: algebraic.Some(i.maxOutputBytes),
		PTY:            i.pty,
	})
}

func (i CommandIntent) RedactedSummary() string {
	if !i.IsValid() {
		return "<invalid command intent>"
	}
	return formatRedactedSummary("["+i.kind.String()+":deferred]", i.command, i.argv, optRemotePathStr(i.workDir), i.env, i.pty)
}

func (i CommandIntent) AuditCommandPayload() string {
	if !i.IsValid() {
		return ""
	}
	return formatAuditCommandPayload(i.kind, i.command, i.argv, optRemotePathStr(i.workDir), i.env, i.pty)
}

func (i CommandIntent) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !i.valid || !i.IsValid() {
		return ErrInvalidCommandPlan
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(commandIntentDomainTag)
	enc.writeUint8(uint8(i.kind))
	enc.writeCommandTail(i.command, i.argv, i.workDir, i.env, i.timeout, i.maxOutputBytes, i.pty)
	return enc.err
}

func (i CommandIntent) Digest() (security.Digest, error) { return digestCanonical(i.WriteCanonical) }
