package execution

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

const launchProfileDomainTag = "xops.execution.launch_profile.v1"

//xops:opaque
//xops:failclosed
type LaunchDialect uint8

const (
	DialectUnknown LaunchDialect = iota // zero value; valid only with InterpreterServer
	DialectPOSIX
	DialectPowerShell
	DialectCmd
	DialectRaw
	DialectFish
	DialectCsh
)

func ParseLaunchDialect(raw string) (LaunchDialect, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "posix":
			return DialectPOSIX, nil
		case "fish":
			return DialectFish, nil
		case "csh":
			return DialectCsh, nil
		case "powershell":
			return DialectPowerShell, nil
		case "cmd":
			return DialectCmd, nil
		case "raw":
			return DialectRaw, nil
		}
	}
	return DialectUnknown, fmt.Errorf("%w: invalid launch_dialect: %s", ErrInvalidLaunchDialect, raw)
}

func (d LaunchDialect) IsValid() bool { return d >= DialectPOSIX && d <= DialectCsh }

func (d LaunchDialect) IsZero() bool { return d == DialectUnknown }

// IsUnixShell matches posix/fish/csh; do not conflate with POSIX Bourne (see LaunchProfile.IsPOSIXBourne).
func (d LaunchDialect) IsUnixShell() bool {
	return d == DialectPOSIX || d == DialectFish || d == DialectCsh
}

func (d LaunchDialect) String() string {
	return enumName(uint8(d), "unknown", "unknown", "posix", "powershell", "cmd", "raw", "fish", "csh")
}

func (d LaunchDialect) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, d.IsValid(), d.String(), ErrInvalidLaunchDialect, uint8(d))
}

func (d LaunchDialect) MarshalText() ([]byte, error) { return d.AppendText(nil) }

func (d *LaunchDialect) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(d, DialectUnknown, text, ParseLaunchDialect)
}

//xops:opaque
//xops:failclosed
type Interpreter uint8

const (
	InterpreterInvalid Interpreter = iota
	InterpreterServer
	InterpreterSH
	InterpreterBash
	InterpreterZsh
	InterpreterPowerShell
	InterpreterPwsh
	InterpreterCmd
	InterpreterFish
	InterpreterCsh
	InterpreterTcsh
)

func ParseInterpreter(raw string) (Interpreter, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "server":
			return InterpreterServer, nil
		case "sh":
			return InterpreterSH, nil
		case "bash":
			return InterpreterBash, nil
		case "zsh":
			return InterpreterZsh, nil
		case "fish":
			return InterpreterFish, nil
		case "csh":
			return InterpreterCsh, nil
		case "tcsh":
			return InterpreterTcsh, nil
		case "powershell":
			return InterpreterPowerShell, nil
		case "pwsh":
			return InterpreterPwsh, nil
		case "cmd":
			return InterpreterCmd, nil
		}
	}
	return InterpreterInvalid, fmt.Errorf("%w: invalid interpreter: %s", ErrInvalidInterpreter, raw)
}

func (i Interpreter) IsValid() bool { return i >= InterpreterServer && i <= InterpreterTcsh }

func (i Interpreter) IsZero() bool { return i == InterpreterInvalid }

// IsPOSIXShell matches only sh/bash/zsh and excludes fish/csh/tcsh (INV-E4).
func (i Interpreter) IsPOSIXShell() bool {
	return i == InterpreterSH || i == InterpreterBash || i == InterpreterZsh
}

func (i Interpreter) IsCshFamily() bool {
	return i == InterpreterCsh || i == InterpreterTcsh
}

func (i Interpreter) IsUnixShell() bool {
	return i.IsPOSIXShell() || i == InterpreterFish || i.IsCshFamily()
}

func (i Interpreter) IsPowerShell() bool {
	return i == InterpreterPowerShell || i == InterpreterPwsh
}

func (i Interpreter) String() string {
	return enumName(uint8(i), "invalid", "invalid", "server", "sh", "bash", "zsh", "powershell", "pwsh", "cmd", "fish", "csh", "tcsh")
}

func (i Interpreter) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, i.IsValid(), i.String(), ErrInvalidInterpreter, uint8(i))
}

func (i Interpreter) MarshalText() ([]byte, error) { return i.AppendText(nil) }

func (i *Interpreter) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(i, InterpreterInvalid, text, ParseInterpreter)
}

//xops:opaque
//xops:failclosed
type LoginMode uint8

const (
	LoginModeUnset LoginMode = iota
	LoginModeDisabled
	LoginModeLogin
	LoginModeInherit
)

func ParseLoginMode(raw string) (LoginMode, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "disabled", "non_login", "non-login", "false":
			return LoginModeDisabled, nil
		case "login", "enabled", "true":
			return LoginModeLogin, nil
		case "inherit":
			return LoginModeInherit, nil
		}
	}
	return LoginModeUnset, fmt.Errorf("%w: invalid login_mode: %s", ErrInvalidLoginMode, raw)
}

func (m LoginMode) IsValid() bool { return m >= LoginModeDisabled && m <= LoginModeInherit }

func (m LoginMode) IsZero() bool { return m == LoginModeUnset }

func (m LoginMode) String() string {
	return enumName(uint8(m), "unset", "unset", "disabled", "login", "inherit")
}

func (m LoginMode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, m.IsValid(), m.String(), ErrInvalidLoginMode, uint8(m))
}

func (m LoginMode) MarshalText() ([]byte, error) { return m.AppendText(nil) }

func (m *LoginMode) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(m, LoginModeUnset, text, ParseLoginMode)
}

type LaunchProfileSpec struct {
	Dialect     algebraic.Option[LaunchDialect]
	Interpreter Interpreter
	Login       LoginMode
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type LaunchProfile struct {
	dialect     algebraic.Option[LaunchDialect]
	interpreter Interpreter
	login       LoginMode
	valid       bool
}

func DefaultServerLaunchProfile() LaunchProfile {
	return LaunchProfile{
		dialect:     algebraic.None[LaunchDialect](),
		interpreter: InterpreterServer,
		login:       LoginModeInherit,
		valid:       true,
	}
}

func POSIXLaunchProfile(interp Interpreter, login LoginMode) (LaunchProfile, error) {
	return NewLaunchProfile(LaunchProfileSpec{
		Dialect:     algebraic.Some(DialectPOSIX),
		Interpreter: interp,
		Login:       login,
	})
}

func NewLaunchProfile(spec LaunchProfileSpec) (LaunchProfile, error) {
	if !spec.Interpreter.IsValid() {
		return LaunchProfile{}, fmt.Errorf("%w: %w", ErrInvalidLaunchProfile, ErrInvalidInterpreter)
	}
	if !spec.Login.IsValid() {
		return LaunchProfile{}, fmt.Errorf("%w: %w", ErrInvalidLaunchProfile, ErrInvalidLoginMode)
	}
	dialect, hasDialect := spec.Dialect.Get()
	if hasDialect && !dialect.IsValid() {
		return LaunchProfile{}, fmt.Errorf("%w: %w", ErrInvalidLaunchProfile, ErrInvalidLaunchDialect)
	}
	if err := validateProfileCombination(dialect, hasDialect, spec.Interpreter, spec.Login); err != nil {
		return LaunchProfile{}, err
	}
	return LaunchProfile{
		dialect:     spec.Dialect,
		interpreter: spec.Interpreter,
		login:       spec.Login,
		valid:       true,
	}, nil
}

func validateProfileCombination(dialect LaunchDialect, hasDialect bool, interp Interpreter, login LoginMode) error {
	switch interp {
	case InterpreterServer:
		if login != LoginModeInherit {
			return fmt.Errorf("%w: interpreter %s does not support login mode %s", ErrUnsupportedExecutionCombination, interp.String(), login.String())
		}
		return nil
	case InterpreterSH, InterpreterBash, InterpreterZsh, InterpreterFish, InterpreterCsh, InterpreterTcsh:
		return validateUnixShellProfile(dialect, hasDialect, interp, login)
	case InterpreterPowerShell, InterpreterPwsh:
		return validatePowerShellProfile(dialect, hasDialect, interp, login)
	case InterpreterCmd:
		return validateCmdProfile(dialect, hasDialect, login)
	default:
		return fmt.Errorf("%w: unknown interpreter: %d", ErrInvalidLaunchProfile, uint64(interp))
	}
}

func validateUnixShellProfile(dialect LaunchDialect, hasDialect bool, interp Interpreter, login LoginMode) error {
	if !hasDialect || !dialect.IsUnixShell() {
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, dialect.String(), interp.String())
	}
	if login == LoginModeLogin && (interp == InterpreterSH || interp.IsCshFamily()) {
		return fmt.Errorf("%w: interpreter %s does not support login mode %s", ErrUnsupportedExecutionCombination, interp.String(), login.String())
	}
	return nil
}

func validatePowerShellProfile(dialect LaunchDialect, hasDialect bool, interp Interpreter, login LoginMode) error {
	if login == LoginModeLogin {
		return fmt.Errorf("%w: interpreter %s does not support login mode %s", ErrUnsupportedExecutionCombination, interp.String(), login.String())
	}
	if !hasDialect || dialect == DialectRaw {
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, dialect.String(), interp.String())
	}
	return nil
}

func validateCmdProfile(dialect LaunchDialect, hasDialect bool, login LoginMode) error {
	if login == LoginModeLogin {
		return fmt.Errorf("%w: interpreter %s does not support login mode %s", ErrUnsupportedExecutionCombination, InterpreterCmd.String(), login.String())
	}
	if !hasDialect || dialect != DialectCmd {
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, dialect.String(), InterpreterCmd.String())
	}
	return nil
}

func (p LaunchProfile) IsValid() bool {
	return p.valid && p.interpreter.IsValid() && p.login.IsValid()
}

func (p LaunchProfile) IsZero() bool { return !p.IsValid() }

func (p LaunchProfile) Dialect() LaunchDialect {
	if !p.IsValid() {
		return DialectUnknown
	}
	return p.dialect.OrElse(DialectUnknown)
}

func (p LaunchProfile) DialectOption() algebraic.Option[LaunchDialect] {
	if !p.IsValid() {
		return algebraic.None[LaunchDialect]()
	}
	return p.dialect
}

func (p LaunchProfile) Interpreter() Interpreter {
	if !p.IsValid() {
		return InterpreterInvalid
	}
	return p.interpreter
}

func (p LaunchProfile) LoginMode() LoginMode {
	if !p.IsValid() {
		return LoginModeUnset
	}
	return p.login
}

// IsPOSIXBourne requires DialectPOSIX with server or sh/bash/zsh, excluding fish/csh/tcsh (INV-E4).
func (p LaunchProfile) IsPOSIXBourne() bool {
	if !p.IsValid() {
		return false
	}
	d := p.Dialect()
	if p.interpreter == InterpreterServer {
		return d == DialectPOSIX
	}
	return d == DialectPOSIX && p.interpreter.IsPOSIXShell()
}

func (p LaunchProfile) ValidatePOSIXBourne() error {
	if !p.IsPOSIXBourne() {
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrNotPOSIXBourne, p.Dialect().String(), p.Interpreter().String())
	}
	return nil
}

func (p LaunchProfile) Equal(other LaunchProfile) bool {
	return p.IsValid() && other.IsValid() &&
		algebraic.EqualOption(p.dialect, other.dialect) &&
		p.interpreter == other.interpreter &&
		p.login == other.login
}

func (p LaunchProfile) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.IsValid() {
		return ErrInvalidLaunchProfile
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(launchProfileDomainTag)
	if d, ok := p.dialect.Get(); ok {
		enc.writeUint8(1)
		enc.writeUint8(uint8(d))
	} else {
		enc.writeUint8(0)
	}
	enc.writeUint8(uint8(p.interpreter))
	enc.writeUint8(uint8(p.login))
	return enc.err
}

type launchProfileWire struct {
	Dialect     algebraic.Option[LaunchDialect] `json:"launch_dialect,omitzero"`
	Interpreter algebraic.Option[Interpreter]   `json:"interpreter"`
	Login       algebraic.Option[LoginMode]     `json:"login"`
}

func (p LaunchProfile) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.IsValid() {
		return ErrInvalidLaunchProfile
	}
	return jsonv2.MarshalEncode(enc, launchProfileWire{
		Dialect:     p.dialect,
		Interpreter: algebraic.Some(p.interpreter),
		Login:       algebraic.Some(p.login),
	})
}

func (p *LaunchProfile) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(p, dec, ErrInvalidLaunchProfile, func(w launchProfileWire) (LaunchProfile, error) {
		interp, okI := w.Interpreter.Get()
		login, okL := w.Login.Get()
		if !okI || !okL {
			return LaunchProfile{}, fmt.Errorf("%w: missing required field interpreter/login", ErrInvalidLaunchProfile)
		}
		return NewLaunchProfile(LaunchProfileSpec{
			Dialect:     w.Dialect,
			Interpreter: interp,
			Login:       login,
		})
	})
}
