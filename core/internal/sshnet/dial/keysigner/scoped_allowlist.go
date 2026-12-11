package keysigner

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type ScopedKeyFileKind uint8

const (
	ScopedKeyFileInvalid ScopedKeyFileKind = iota
	ScopedKeyFilePrivateKey
	ScopedKeyFilePublicOrCert
)

func (k ScopedKeyFileKind) IsValid() bool {
	return k == ScopedKeyFilePrivateKey || k == ScopedKeyFilePublicOrCert
}
func (k ScopedKeyFileKind) IsZero() bool { return !k.IsValid() }
func (k ScopedKeyFileKind) String() string {
	switch k {
	case ScopedKeyFilePrivateKey:
		return "private_key"
	case ScopedKeyFilePublicOrCert:
		return "public_or_cert"
	default:
		return "invalid"
	}
}

type ScopedKeyFileSpec struct {
	RootDir  pathalg.LocalDir
	FileName pathalg.LocalRootedDest
	Kind     ScopedKeyFileKind
}

type scopedKeyFileEntry struct {
	rootDir  pathalg.LocalDir
	fileName pathalg.LocalRootedDest
}

//xops:opaque
//xops:failclosed
type ScopedKeyAllowlist struct {
	baseDir        algebraic.Option[pathalg.LocalDir]
	privateEntries map[string]scopedKeyFileEntry
	publicEntries  map[string]scopedKeyFileEntry
	valid          bool
}

func NewScopedKeyAllowlist(baseDir algebraic.Option[pathalg.LocalDir], specs []ScopedKeyFileSpec) (ScopedKeyAllowlist, error) {
	if base, ok := baseDir.Get(); ok && (!base.IsValid() || !base.IsAbs()) {
		return ScopedKeyAllowlist{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "base_dir"))
	}
	priv := make(map[string]scopedKeyFileEntry, len(specs))
	pub := make(map[string]scopedKeyFileEntry, len(specs))
	for _, sp := range specs {
		if !sp.RootDir.IsValid() || !sp.RootDir.IsAbs() {
			return ScopedKeyAllowlist{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "root_dir"))
		}
		if !sp.FileName.IsValid() {
			return ScopedKeyAllowlist{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "file_name"))
		}
		key, err := canonicalScopedEntryKey(sp.RootDir, sp.FileName)
		if err != nil {
			return ScopedKeyAllowlist{}, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "scoped_key_file"))
		}
		entry := scopedKeyFileEntry{rootDir: sp.RootDir, fileName: sp.FileName}
		switch sp.Kind {
		case ScopedKeyFilePrivateKey:
			priv[key] = entry
		case ScopedKeyFilePublicOrCert:
			pub[key] = entry
		default:
			return ScopedKeyAllowlist{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "kind"))
		}
	}
	return ScopedKeyAllowlist{baseDir: baseDir, privateEntries: priv, publicEntries: pub, valid: true}, nil
}

func (a ScopedKeyAllowlist) IsValid() bool { return a.valid }
func (a ScopedKeyAllowlist) IsZero() bool  { return !a.valid }
func (a ScopedKeyAllowlist) Len() int {
	if !a.valid {
		return 0
	}
	return len(a.privateEntries) + len(a.publicEntries)
}
func (a ScopedKeyAllowlist) PrivateKeyCount() int {
	if !a.valid {
		return 0
	}
	return len(a.privateEntries)
}

func (a ScopedKeyAllowlist) lookupPrivateKey(src pathalg.LocalSourcePath) (scopedKeyFileEntry, bool, error) {
	return a.lookup(src, a.privateEntries)
}

func (a ScopedKeyAllowlist) lookupPublicOrCert(src pathalg.LocalSourcePath) (scopedKeyFileEntry, bool, error) {
	return a.lookup(src, a.publicEntries)
}

func (a ScopedKeyAllowlist) lookup(src pathalg.LocalSourcePath, table map[string]scopedKeyFileEntry) (scopedKeyFileEntry, bool, error) {
	if !a.valid || !src.IsValid() {
		return scopedKeyFileEntry{}, false, nil
	}
	key, ok, err := a.canonicalLookupKey(src)
	if err != nil || !ok {
		return scopedKeyFileEntry{}, false, err
	}
	entry, found := table[key]
	return entry, found, nil
}

func (a ScopedKeyAllowlist) canonicalLookupKey(src pathalg.LocalSourcePath) (string, bool, error) {
	switch src.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		return src.String(), true, nil
	case pathalg.LocalPathWindowsDrive:
		return strings.ToLower(src.String()), true, nil
	case pathalg.LocalPathRelative:
		base, hasBase := a.baseDir.Get()
		if !hasBase || !base.IsValid() || !base.IsAbs() {
			return "", false, nil
		}
		flavor := pathalg.LocalPathFlavorPOSIX
		if base.Kind() == pathalg.LocalPathWindowsDrive {
			flavor = pathalg.LocalPathFlavorWindows
		}
		relDest, err := pathalg.ParseLocalRootedDestFor(src.String(), flavor)
		if err != nil {
			return "", false, err
		}
		key, err := canonicalScopedEntryKey(base, relDest)
		if err != nil {
			return "", false, err
		}
		return key, true, nil
	default:
		return "", false, nil
	}
}

func canonicalScopedEntryKey(rootDir pathalg.LocalDir, fileName pathalg.LocalRootedDest) (string, error) {
	joined, err := rootDir.JoinDest(fileName)
	if err != nil {
		return "", err
	}
	if joined.Kind() == pathalg.LocalPathWindowsDrive {
		return strings.ToLower(joined.String()), nil
	}
	return joined.String(), nil
}

func pathNotAllowedErr(rawPath string) error {
	return domi18n.WrapS(ports.ErrAuthFailed, ports.ErrPermissionDenied, domi18n.KeyKeySignerPathNotAllowed, domi18n.BoundStr("target", rawPath))
}

func (k *KeySigner) hasScopedKeyMode() bool {
	return k.scopedFS != nil && k.scopedKeys.IsValid()
}

func (k *KeySigner) resolveAllowedPrivateKeyEntry(
	ctx context.Context,
	tc option.TokenContext,
	rawPath string,
) (scopedKeyFileEntry, ports.ReadLimits, error) {
	var zeroLimits ports.ReadLimits
	if err := ctx.Err(); err != nil {
		return scopedKeyFileEntry{}, zeroLimits, err
	}
	srcPath, err := ResolveLocalFilePath(k.env, tc, rawPath)
	if err != nil {
		return scopedKeyFileEntry{}, zeroLimits, err
	}
	entry, ok, lErr := k.scopedKeys.lookupPrivateKey(srcPath)
	if lErr != nil || !ok {
		return scopedKeyFileEntry{}, zeroLimits, pathNotAllowedErr(rawPath)
	}
	limits, err := ports.NewReadLimits(MaxPrivateKeyFileBytes)
	if err != nil {
		return scopedKeyFileEntry{}, zeroLimits, err
	}
	return entry, limits, nil
}

func wrapScopedPrivateKeyErr(ctx context.Context, rawPath string, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, ports.ErrAuthFailed) {
		return err
	}
	return domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyKeySignerReadKeyFailed, domi18n.BoundStr("target", rawPath))
}

func (k *KeySigner) readScopedPublicBytes(
	ctx context.Context,
	tc option.TokenContext,
	rawPath string,
	autoDiscovered bool,
	readErrKey domi18n.MessageID,
) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	srcPath, err := ResolveLocalFilePath(k.env, tc, rawPath)
	if err != nil {
		if autoDiscovered {
			return nil, false, nil
		}
		return nil, false, err
	}
	entry, ok, lErr := k.scopedKeys.lookupPublicOrCert(srcPath)
	if lErr != nil || !ok {
		if autoDiscovered {
			return nil, false, nil
		}
		return nil, false, pathNotAllowedErr(rawPath)
	}
	limits, err := ports.NewReadLimits(MaxCertFileBytes)
	if err != nil {
		return nil, false, err
	}
	var raw []byte
	err = k.scopedFS.WithRoot(entry.rootDir, func(root ports.RootHandle) error {
		var rErr error
		raw, rErr = root.ReadAllBounded(entry.fileName, limits)
		return rErr
	})
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, ports.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, domi18n.WrapS(ports.ErrAuthFailed, err, readErrKey, domi18n.BoundStr("target", rawPath))
	}
	return raw, true, nil
}
