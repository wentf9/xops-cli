package sftpglob

import (
	"context"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ExpandMany(
	ctx context.Context,
	tokens []sftpparse.ParsedToken,
	allowBackslash bool,
	lister DirLister,
	errSyntax, errNotFound error,
) ([]string, bool, error) {
	budget := &Budget{}
	seen := make(map[string]struct{}, len(tokens))
	var out []string
	expanded := false
	for _, tok := range tokens {
		if tok.HasWild() {
			matched, err := ExpandSegments(ctx, tok, allowBackslash, lister, budget, errSyntax, errNotFound)
			if err != nil {
				return nil, false, err
			}
			expanded = true
			out = appendUnique(out, seen, matched)
			continue
		}
		out = appendUnique(out, seen, []string{tok.Literal()})
	}
	return out, expanded, nil
}

func ExpandSingleForCD(
	ctx context.Context,
	tok sftpparse.ParsedToken,
	allowBackslash bool,
	lister DirLister,
	errSyntax, errNotFound error,
) (string, error) {
	if !tok.HasWild() {
		return tok.Literal(), nil
	}
	matched, err := ExpandSegments(ctx, tok, allowBackslash, lister, &Budget{}, errSyntax, errNotFound)
	if err != nil {
		return "", err
	}
	if len(matched) > 1 {
		return "", i18n.EF(errSyntax, i18n.KeySFTPGlobMultipleCD,
			i18n.BoundStr("pattern", tok.RawPattern()),
			i18n.Int("count", len(matched)),
		)
	}
	return matched[0], nil
}

func appendUnique(dst []string, seen map[string]struct{}, items []string) []string {
	for _, it := range items {
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		dst = append(dst, it)
	}
	return dst
}
