package engineutil

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func MergeVerifiedAuth(existing inventory.AuthMethod, meta ports.VerifiedConnectionMeta, newRef secret.Ref) (inventory.AuthMethod, error) {
	if meta.AuthKind == ports.VerifiedAuthKeyPassphrase {
		pb, err := inventory.NewKeyPassphraseBinding(newRef, meta.KeyFingerprint)
		if err != nil {
			return nil, err
		}
		return bindPassphraseToAuth(existing, meta.KeyPath, pb)
	}
	pwAuth, err := inventory.NewAuthPassword(newRef)
	if err != nil {
		return nil, err
	}
	return bindPasswordToAuth(existing, pwAuth)
}

func bindPasswordToAuth(existing inventory.AuthMethod, pwAuth *inventory.AuthPassword) (inventory.AuthMethod, error) {
	next, replaced, err := replacePasswordsRecursive(existing, pwAuth)
	if err != nil {
		return nil, err
	}
	if replaced {
		return next, nil
	}
	if comp, ok := existing.(*inventory.AuthComposite); ok {
		subs := append(comp.Methods(), pwAuth)
		return inventory.NewAuthComposite(algebraic.NewNonEmpty(subs[0], subs[1:]...))
	}
	return inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](existing, pwAuth))
}

func replacePasswordsRecursive(existing inventory.AuthMethod, pwAuth *inventory.AuthPassword) (inventory.AuthMethod, bool, error) {
	switch v := existing.(type) {
	case *inventory.AuthPassword:
		return pwAuth, true, nil
	case *inventory.AuthComposite:
		return replacePasswordsInComposite(v, pwAuth)
	case *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return existing, false, nil
	default:
		return nil, false, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func replacePasswordsInComposite(comp *inventory.AuthComposite, pwAuth *inventory.AuthPassword) (inventory.AuthMethod, bool, error) {
	subs := comp.Methods()
	nextSubs := make([]inventory.AuthMethod, len(subs))
	anyReplaced := false
	for i, sub := range subs {
		nextSub, rep, err := replacePasswordsRecursive(sub, pwAuth)
		if err != nil {
			return nil, false, err
		}
		nextSubs[i] = nextSub
		anyReplaced = anyReplaced || rep
	}
	if !anyReplaced {
		return comp, false, nil
	}
	rebuilt, err := inventory.NewAuthComposite(algebraic.NewNonEmpty(nextSubs[0], nextSubs[1:]...))
	return rebuilt, err == nil, err
}

func bindPassphraseToAuth(existing inventory.AuthMethod, keyPath string, pb inventory.KeyPassphraseBinding) (inventory.AuthMethod, error) {
	switch v := existing.(type) {
	case *inventory.AuthPrivateKey:
		if privateKeyMatchesPath(v, keyPath) {
			return bindPassphraseToPrivateKey(v, keyPath, pb)
		}
		return appendPassphraseKey(existing, keyPath, pb)
	case *inventory.AuthComposite:
		return bindPassphraseToComposite(v, keyPath, pb)
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return appendPassphraseKey(existing, keyPath, pb)
	default:
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func bindPassphraseToPrivateKey(pk *inventory.AuthPrivateKey, keyPath string, pb inventory.KeyPassphraseBinding) (inventory.AuthMethod, error) {
	parts, err := splitBindPrivateKey(pk, keyPath, pb)
	if err != nil {
		return nil, err
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return inventory.NewAuthComposite(algebraic.NewNonEmpty(parts[0], parts[1:]...))
}

func splitBindPrivateKey(pk *inventory.AuthPrivateKey, keyPath string, pb inventory.KeyPassphraseBinding) ([]inventory.AuthMethod, error) {
	paths := pk.KeyPaths().Slice()
	if len(paths) == 1 {
		updated, err := inventory.NewAuthPrivateKey(pk.KeyPaths(), algebraic.Some(pb), pk.CertPaths())
		if err != nil {
			return nil, err
		}
		return []inventory.AuthMethod{updated}, nil
	}
	matched, remaining, found := partitionKeyPaths(paths, keyPath)
	if !found {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "KeyPath"))
	}
	bound, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(matched), algebraic.Some(pb), pk.CertPaths())
	if err != nil {
		return nil, err
	}
	if len(remaining) == 0 {
		return []inventory.AuthMethod{bound}, nil
	}
	restPass := algebraic.None[inventory.KeyPassphraseBinding]()
	if existingPB, ok := pk.Passphrase().Get(); ok && !existingPB.KeyFingerprint().Equal(pb.KeyFingerprint()) {
		restPass = algebraic.Some(existingPB)
	}
	rest, err := inventory.NewAuthPrivateKey(
		algebraic.NewNonEmpty(remaining[0], remaining[1:]...),
		restPass,
		pk.CertPaths(),
	)
	if err != nil {
		return nil, err
	}
	return []inventory.AuthMethod{bound, rest}, nil
}

func partitionKeyPaths(paths []inventory.KeyPathSpec, keyPath string) (inventory.KeyPathSpec, []inventory.KeyPathSpec, bool) {
	var matched inventory.KeyPathSpec
	found := false
	remaining := make([]inventory.KeyPathSpec, 0, len(paths))
	for _, kp := range paths {
		if kp.String() == keyPath {
			if !found {
				matched, found = kp, true
			}
			continue
		}
		remaining = append(remaining, kp)
	}
	return matched, remaining, found
}

func appendPassphraseKey(existing inventory.AuthMethod, keyPath string, pb inventory.KeyPassphraseBinding) (inventory.AuthMethod, error) {
	pk, err := newSinglePrivateKeyAuth(keyPath, pb)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](pk, existing))
}

func privateKeyMatchesPath(pk *inventory.AuthPrivateKey, keyPath string) bool {
	if pk == nil || !pk.IsValid() || keyPath == "" {
		return false
	}
	return slices.ContainsFunc(pk.KeyPaths().Slice(), func(kp inventory.KeyPathSpec) bool { return kp.String() == keyPath })
}

func bindPassphraseToComposite(comp *inventory.AuthComposite, keyPath string, pb inventory.KeyPassphraseBinding) (inventory.AuthMethod, error) {
	nextComp, matched, err := bindPassphraseCompositeRecursive(comp, keyPath, pb)
	if err != nil {
		return nil, err
	}
	if matched {
		return nextComp, nil
	}
	pk, err := newSinglePrivateKeyAuth(keyPath, pb)
	if err != nil {
		return nil, err
	}
	subs := comp.Methods()
	nextSubs := make([]inventory.AuthMethod, 0, len(subs)+1)
	nextSubs = append(nextSubs, pk)
	nextSubs = append(nextSubs, subs...)
	return inventory.NewAuthComposite(algebraic.NewNonEmpty(nextSubs[0], nextSubs[1:]...))
}

func bindPassphraseCompositeRecursive(comp *inventory.AuthComposite, keyPath string, pb inventory.KeyPassphraseBinding) (inventory.AuthMethod, bool, error) {
	subs := comp.Methods()
	nextSubs := make([]inventory.AuthMethod, 0, len(subs))
	anyMatched := false
	for _, sub := range subs {
		parts, matched, err := bindPassphraseSubMethod(sub, keyPath, pb)
		if err != nil {
			return nil, false, err
		}
		nextSubs = append(nextSubs, parts...)
		anyMatched = anyMatched || matched
	}
	if !anyMatched {
		return comp, false, nil
	}
	rebuilt, err := inventory.NewAuthComposite(algebraic.NewNonEmpty(nextSubs[0], nextSubs[1:]...))
	return rebuilt, err == nil, err
}

func bindPassphraseSubMethod(sub inventory.AuthMethod, keyPath string, pb inventory.KeyPassphraseBinding) ([]inventory.AuthMethod, bool, error) {
	switch v := sub.(type) {
	case *inventory.AuthPrivateKey:
		if !privateKeyMatchesPath(v, keyPath) {
			return []inventory.AuthMethod{v}, false, nil
		}
		parts, err := splitBindPrivateKey(v, keyPath, pb)
		return parts, err == nil, err
	case *inventory.AuthComposite:
		nextComp, matched, err := bindPassphraseCompositeRecursive(v, keyPath, pb)
		if err != nil {
			return nil, false, err
		}
		return []inventory.AuthMethod{nextComp}, matched, nil
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return []inventory.AuthMethod{sub}, false, nil
	default:
		return nil, false, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "AuthMethod"))
	}
}

func newSinglePrivateKeyAuth(keyPath string, pb inventory.KeyPassphraseBinding) (*inventory.AuthPrivateKey, error) {
	kp, err := inventory.ParseKeyPathSpec(keyPath)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(pb), nil)
}

func FindReplacedAuthRefs(auth inventory.AuthMethod, meta ports.VerifiedConnectionMeta) []secret.Ref {
	refs := collectReplacedAuthRefs(auth, meta)
	if len(refs) <= 1 {
		return refs
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}

func collectReplacedAuthRefs(auth inventory.AuthMethod, meta ports.VerifiedConnectionMeta) []secret.Ref {
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		if meta.AuthKind != ports.VerifiedAuthKeyPassphrase {
			if ref, ok := v.PasswordRef().Get(); ok {
				return []secret.Ref{ref}
			}
		}
		return nil
	case *inventory.AuthPrivateKey:
		return collectReplacedPrivateKeyRefs(v, meta)
	case *inventory.AuthComposite:
		var out []secret.Ref
		for _, sub := range v.Methods() {
			out = append(out, collectReplacedAuthRefs(sub, meta)...)
		}
		return out
	case *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return nil
	default:
		return nil
	}
}

func collectReplacedPrivateKeyRefs(pk *inventory.AuthPrivateKey, meta ports.VerifiedConnectionMeta) []secret.Ref {
	if meta.AuthKind != ports.VerifiedAuthKeyPassphrase || !privateKeyMatchesPath(pk, meta.KeyPath) {
		return nil
	}
	pb, ok := pk.Passphrase().Get()
	if !ok {
		return nil
	}
	paths := pk.KeyPaths().Slice()
	_, remaining, _ := partitionKeyPaths(paths, meta.KeyPath)
	if len(paths) == 1 || len(remaining) == 0 || pb.KeyFingerprint().Equal(meta.KeyFingerprint) {
		return []secret.Ref{pb.PassphraseRef()}
	}
	return nil
}
