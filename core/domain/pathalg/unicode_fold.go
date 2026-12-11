package pathalg

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"golang.org/x/text/unicode/norm"
)

func NormalizeNFC(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", domi18n.EF(ErrInvalidUTF8, domi18n.KeyCommonInvalidUTF8)
	}
	return norm.NFC.String(s), nil
}

func NormalizeNFD(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", domi18n.EF(ErrInvalidUTF8, domi18n.KeyCommonInvalidUTF8)
	}
	return norm.NFD.String(s), nil
}

func FoldCollisionKey(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", domi18n.EF(ErrInvalidUTF8, domi18n.KeyCommonInvalidUTF8)
	}
	nfd := norm.NFD.String(name)
	expanded := expandFullAndSimpleFold(nfd)
	renorm := norm.NFD.String(expanded)
	return strings.Map(canonicalSimpleFoldRune, renorm), nil
}

func FoldLocalDestKey(dest LocalRootedDest) (string, error) {
	if !dest.IsValid() {
		return "", domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dest"))
	}
	return foldSlashPath(dest.rel)
}

func SameFoldedKey(a, b string) (bool, error) {
	ka, err := FoldCollisionKey(a)
	if err != nil {
		return false, err
	}
	kb, err := FoldCollisionKey(b)
	if err != nil {
		return false, err
	}
	return ka == kb, nil
}

type CollisionSet struct {
	seen map[string]string
}

func NewCollisionSet() *CollisionSet {
	return &CollisionSet{seen: make(map[string]string)}
}

func (s *CollisionSet) Add(raw string) error {
	if s == nil {
		return ErrNilReceiver
	}
	return addCollision(&s.seen, raw)
}

func (s *CollisionSet) LookupFolded(raw string) (string, bool, error) {
	if s == nil {
		return "", false, ErrNilReceiver
	}
	return lookupCollision(s.seen, raw)
}

func CheckComponentCollisions(names []string) error {
	return checkCollisions(names)
}

func CheckPathCollisions(paths []LocalRootedDest) error {
	strs := make([]string, 0, len(paths))
	for _, p := range paths {
		if !p.IsValid() {
			return domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dest"))
		}
		strs = append(strs, p.rel)
	}
	return checkCollisions(strs)
}

func foldSlashPath(rel string) (string, error) {
	if !strings.ContainsRune(rel, '/') {
		return FoldCollisionKey(rel)
	}
	parts := strings.Split(rel, "/")
	for i, seg := range parts {
		folded, err := FoldCollisionKey(seg)
		if err != nil {
			return "", err
		}
		parts[i] = folded
	}
	return strings.Join(parts, "/"), nil
}

func addCollision(seen *map[string]string, raw string) error {
	key, err := foldSlashPath(raw)
	if err != nil {
		return err
	}
	if *seen == nil {
		*seen = make(map[string]string)
	}
	if _, exists := (*seen)[key]; exists {
		return domi18n.EF(ErrNameCollision, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "name"), domi18n.BoundStr("value", raw))
	}
	(*seen)[key] = raw
	return nil
}

func lookupCollision(seen map[string]string, raw string) (string, bool, error) {
	key, err := foldSlashPath(raw)
	if err != nil {
		return "", false, err
	}
	if seen == nil {
		return "", false, nil
	}
	prev, ok := seen[key]
	return prev, ok, nil
}

func checkCollisions(names []string) error {
	ordered := slices.Clone(names)
	slices.Sort(ordered)
	seen := make(map[string]string, len(ordered))
	for _, name := range ordered {
		if err := addCollision(&seen, name); err != nil {
			return err
		}
	}
	return nil
}

func expandFullAndSimpleFold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if repl, ok := fullCaseFoldExpansion(r); ok {
			for _, rr := range repl {
				b.WriteRune(canonicalSimpleFoldRune(rr))
			}
			continue
		}
		b.WriteRune(canonicalSimpleFoldRune(r))
	}
	return b.String()
}

// canonicalSimpleFoldRune picks the lowest lowercase CCC==0 base rune in the SimpleFold orbit
// (e.g. U+03B9 over CCC=240 U+0345) so a subsequent NFD pass cannot reorder combining marks across accents.
func canonicalSimpleFoldRune(r rune) rune {
	bestBaseLower, bestLower, minR := rune(-1), rune(-1), r
	for cur := r; ; {
		minR = min(minR, cur)
		bestBaseLower, bestLower = considerLowerOrbitRune(cur, bestBaseLower, bestLower)
		if cur = unicode.SimpleFold(cur); cur == r {
			break
		}
	}
	if bestBaseLower >= 0 {
		return bestBaseLower
	}
	if bestLower >= 0 {
		return bestLower
	}
	return minR
}

func considerLowerOrbitRune(cur, bestBaseLower, bestLower rune) (rune, rune) {
	if !unicode.IsLower(cur) {
		return bestBaseLower, bestLower
	}
	if bestLower < 0 || cur < bestLower {
		bestLower = cur
	}
	if norm.NFC.PropertiesString(string(cur)).CCC() == 0 && (bestBaseLower < 0 || cur < bestBaseLower) {
		bestBaseLower = cur
	}
	return bestBaseLower, bestLower
}

func fullCaseFoldExpansion(r rune) (string, bool) {
	switch r {
	case '\u00df', '\u1e9e':
		return "ss", true
	case '\u0149':
		return "\u02bcn", true
	case '\u0587':
		return "\u0565\u0582", true
	case '\u1e9a':
		return "a\u02be", true
	case '\ufb00':
		return "ff", true
	case '\ufb01':
		return "fi", true
	case '\ufb02':
		return "fl", true
	case '\ufb03':
		return "ffi", true
	case '\ufb04':
		return "ffl", true
	case '\ufb05', '\ufb06':
		return "st", true
	case '\ufb13':
		return "\u0574\u0576", true
	case '\ufb14':
		return "\u0574\u0565", true
	case '\ufb15':
		return "\u0574\u056b", true
	case '\ufb16':
		return "\u057e\u0576", true
	case '\ufb17':
		return "\u0574\u056d", true
	default:
		return "", false
	}
}
