package openssh

import "testing"

func TestMatchOpenSSHWildcardStarBeforeLiteral(t *testing.T) {
	cases := []struct {
		text, pattern string
		want          bool
	}{
		{"*a", "*", true},
		{"*ab", "*b", true},
		{"**", "*?", true},
		{"*", "*", true},
		{"*a", "*b", false},
	}
	for _, tc := range cases {
		if got := matchOpenSSHWildcard(tc.text, tc.pattern); got != tc.want {
			t.Fatalf("matchOpenSSHWildcard(%q, %q) = %v, want %v", tc.text, tc.pattern, got, tc.want)
		}
	}
	if !matchHostPatternList("*a", []string{"*"}) {
		t.Fatal(`matchHostPatternList("*a", ["*"]) must be true`)
	}
	if matchHostPatternList("*a", []string{"*", "!*a"}) {
		t.Fatal(`matchHostPatternList("*a", ["*", "!*a"]) must be false`)
	}
}
