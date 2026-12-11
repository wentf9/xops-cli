package osfsutil

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

//xops:opaque
//xops:failclosed
type ControlSocketPath struct {
	dir, name, native string
	valid             bool
}

func AssembleControlSocketPath(dir, name, native string) ControlSocketPath {
	return ControlSocketPath{dir: dir, name: name, native: native, valid: true}
}

func (p ControlSocketPath) IsValid() bool {
	return p.valid && p.native != "" && p.dir != "" && p.name != ""
}
func (p ControlSocketPath) IsZero() bool       { return !p.IsValid() }
func (p ControlSocketPath) Dir() string        { return algebraic.OrZero(p.IsValid(), p.dir) }
func (p ControlSocketPath) Name() string       { return algebraic.OrZero(p.IsValid(), p.name) }
func (p ControlSocketPath) NativePath() string { return algebraic.OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) String() string     { return algebraic.OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) Equal(o ControlSocketPath) bool {
	return p.IsValid() && o.IsValid() && p.native == o.native
}

func ControlSocketPathFromSource(
	src pathalg.LocalSourcePath,
	toNativeBase func(pathalg.LocalPathKind, string) (string, error),
	validate func(string) (ControlSocketPath, error),
	errInvalid error,
) (ControlSocketPath, error) {
	if !src.IsValid() {
		return ControlSocketPath{}, ErrField(errInvalid, "socket_source")
	}
	native, err := toNativeBase(src.Kind(), src.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return validate(native)
}

func BuildManagedMuxSocketPath(
	dir pathalg.LocalDir,
	percentC string,
	toNativeBase func(pathalg.LocalPathKind, string) (string, error),
	validate func(string) (ControlSocketPath, error),
	errInvalid error,
) (ControlSocketPath, error) {
	if !dir.IsValid() || !IsLowerHex40(percentC) {
		return ControlSocketPath{}, fmt.Errorf("%w: invalid percent_c: %s", errInvalid, percentC)
	}
	nativeDir, err := toNativeBase(dir.Kind(), dir.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return validate(JoinManagedMuxPath(nativeDir, percentC))
}

func ValidateUnixControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (ControlSocketPath, error) {
	dir, name, native, err := ParseUnixControlSocketPath(raw, maxBytes, errInvalid, errTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return AssembleControlSocketPath(dir, name, native), nil
}

func ValidateWindowsControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (ControlSocketPath, error) {
	dir, name, native, err := ParseWindowsControlSocketPath(raw, maxBytes, errInvalid, errTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return AssembleControlSocketPath(dir, name, native), nil
}
