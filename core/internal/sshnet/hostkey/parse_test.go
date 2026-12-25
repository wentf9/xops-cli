package hostkey

import (
	"testing"
)

func globSpecRef(pattern, text string) bool {
	memo := make([]int8, (len(pattern)+1)*(len(text)+1))
	cols := len(text) + 1
	var solve func(pi, ti int) bool
	solve = func(pi, ti int) bool {
		idx := pi*cols + ti
		if memo[idx] != 0 {
			return memo[idx] == 1
		}
		var ok bool
		switch {
		case pi == len(pattern):
			ok = ti == len(text)
		case pattern[pi] == '*':
			ok = solve(pi+1, ti) || (ti < len(text) && solve(pi, ti+1))
		case ti < len(text) && (pattern[pi] == '?' || pattern[pi] == text[ti]):
			ok = solve(pi+1, ti+1)
		}
		if ok {
			memo[idx] = 1
		} else {
			memo[idx] = -1
		}
		return ok
	}
	return solve(0, 0)
}

func TestMatchWildcard_StarBeforeLiteralAndDifferential(t *testing.T) {
	// Pre-fix counterexample witnessed by HostKeySpec.matchWildcard_star_literal_bug:
	// checking '?' || pat == txt before '*' caused "*" to fail on "*a" and "*b" on "*ab".
	for _, tc := range []struct {
		pat, txt string
		want     bool
	}{
		{"*", "*a", true},
		{"*b", "*ab", true},
		{"*a*b", "**a*xb", true},
		{"*", "*", true},
		{"*", "", true},
		{"**", "*x*", true},
		{"?*", "*a", true},
		{"*?", "*", true},
		{"*a", "*b", false},
	} {
		got := matchWildcard(tc.pat, tc.txt)
		ref := globSpecRef(tc.pat, tc.txt)
		if got != tc.want || got != ref {
			t.Fatalf("matchWildcard(%q, %q) = %v (ref=%v), want %v", tc.pat, tc.txt, got, ref, tc.want)
		}
	}

	// Differential sweep across small alphabet including '*', '?', 'a', 'b'.
	patterns := []string{"", "*", "**", "?", "??", "*?", "?*", "*a", "a*", "*a*", "a*b", "*b", "a?b", "*?*", "*a*b*"}
	texts := []string{"", "a", "b", "*", "?", "*a", "a*", "*ab", "**a", "ab", "aab", "abb", "*a*b", "??*"}
	for _, p := range patterns {
		for _, txt := range texts {
			if got, ref := matchWildcard(p, txt), globSpecRef(p, txt); got != ref {
				t.Fatalf("differential drift matchWildcard(%q, %q) = %v, globSpecRef = %v", p, txt, got, ref)
			}
		}
	}
}
