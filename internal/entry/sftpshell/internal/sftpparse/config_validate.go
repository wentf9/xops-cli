package sftpparse

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ShellConfigSpec struct {
	BackendCount       int
	HasSession         bool
	HasStdStreams      bool
	HasLocalFS         bool
	HasScopedLocalFS   bool
	Target             engine.ResolvedTarget
	TargetSpec         string
	CLIOptions         option.OptionLayer
	InitialRemoteDir   algebraic.Option[pathalg.RemotePath]
	InitialLocalDir    algebraic.Option[pathalg.LocalDir]
	SFTPServerPath     algebraic.Option[pathalg.RemotePath]
	SymlinkPolicy      pathalg.SymlinkPolicy
	ScopedLocalOnly    bool
	CommandTimeout     algebraic.Option[algebraic.Duration]
	StreamBuffer       int
	DefaultOverwrite   xferpolicy.DefaultOverwriteMode
	DefaultConcurrency int
	DefaultChunkSize   int64
	Localizer          *i18n.Localizer
}

func ValidateShellConfig(spec ShellConfigSpec, errInvalid error) error {
	if spec.BackendCount == 0 {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigNilEngine)
	}
	if spec.BackendCount > 1 {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "Session"))
	}
	if !spec.HasStdStreams {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigNilStdStreams)
	}
	if err := validateShellTarget(spec, errInvalid); err != nil {
		return err
	}
	if err := validateShellPathsAndPolicy(spec, errInvalid); err != nil {
		return err
	}
	return validateShellOptional(spec, errInvalid)
}

func validateShellTarget(spec ShellConfigSpec, errInvalid error) error {
	hasTarget, hasSpec := !spec.Target.IsZero(), strings.TrimSpace(spec.TargetSpec) != ""
	if !spec.HasSession && hasTarget == hasSpec {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigTargetXOR)
	}
	if spec.HasSession && hasTarget && hasSpec {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigTargetXOR)
	}
	if hasTarget && (!spec.Target.IsValid() || !spec.CLIOptions.IsUnset()) {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigTargetConflict)
	}
	if err := spec.CLIOptions.Validate(); err != nil {
		return i18n.WrapS(errInvalid, err, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "CLIOptions"))
	}
	return nil
}

func validateShellPathsAndPolicy(spec ShellConfigSpec, errInvalid error) error {
	if r, ok := spec.InitialRemoteDir.Get(); ok && !r.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "InitialRemoteDir"))
	}
	if l, ok := spec.InitialLocalDir.Get(); ok && !l.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "InitialLocalDir"))
	}
	if sp, ok := spec.SFTPServerPath.Get(); ok && !sp.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "SFTPServerPath"))
	}
	if !spec.SymlinkPolicy.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "SymlinkPolicy"))
	}
	if spec.ScopedLocalOnly && spec.SymlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigScopedSymlink)
	}
	if spec.ScopedLocalOnly && spec.HasLocalFS && !spec.HasScopedLocalFS {
		return i18n.EF(errInvalid, i18n.KeySFTPScopedLocalFSRequired)
	}
	return nil
}

func validateShellOptional(spec ShellConfigSpec, errInvalid error) error {
	if d, ok := spec.CommandTimeout.Get(); ok && !d.IsPositive() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigTimeoutPositive)
	}
	if spec.StreamBuffer < 0 {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigStreamBufNeg)
	}
	if !spec.DefaultOverwrite.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "DefaultOverwrite"))
	}
	if spec.DefaultConcurrency < 0 {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "DefaultConcurrency"))
	}
	if spec.DefaultChunkSize < 0 {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "DefaultChunkSize"))
	}
	if spec.Localizer != nil && !spec.Localizer.IsValid() {
		return i18n.EF(errInvalid, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "Localizer"))
	}
	return nil
}

func ResolveInitialLocalDir(opt algebraic.Option[pathalg.LocalDir], errInvalid error) (pathalg.LocalDir, error) {
	if d, ok := opt.Get(); ok {
		return d, nil
	}
	d, err := pathalg.ParseLocalDir(".")
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), i18n.WrapS(errInvalid, err, i18n.KeySFTPConfigDefaultLocalDir)
	}
	return d, nil
}

func ResolveShellLocalizer(loc *i18n.Localizer, errInvalid error) (*i18n.Localizer, error) {
	if loc != nil {
		return loc, nil
	}
	def, err := i18n.DefaultLocalizer()
	if err != nil {
		return nil, i18n.WrapS(errInvalid, err, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "Localizer"))
	}
	return def, nil
}

func MergeTransferPrivilege(priv engine.TransferPrivilegeOptions, serverPath algebraic.Option[pathalg.RemotePath]) engine.TransferPrivilegeOptions {
	if priv.SFTPServerPath.IsNone() && serverPath.IsSome() {
		priv.SFTPServerPath = serverPath
	}
	return priv
}
