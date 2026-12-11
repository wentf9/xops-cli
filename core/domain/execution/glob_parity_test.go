package execution_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func TestGlobCharClassParity_SecurityVsPathalg(t *testing.T) {
	validCases := []struct {
		seg     string
		target  string
		wantHit bool
	}{
		{"file-[0-9].conf", "file-7.conf", true},
		{"file-[0-9].conf", "file-a.conf", false},
		{"file-[!0-9].conf", "file-a.conf", true},
		{"file-[!0-9].conf", "file-5.conf", false},
		{"file-[^a-z].conf", "file-9.conf", true},
		{"file-[^a-z].conf", "file-m.conf", false},
		{"node-?.yaml", "node-中.yaml", true},
		{"node-?.yaml", "node-ab.yaml", false},
		{"app-*.log", "app-prod-01.log", true},
		{"[]a]", "]", true},
		{"[]a]", "a", true},
		{"[a-]", "-", true},
	}
	for _, tc := range validCases {
		secHit, err := security.MatchGlob(tc.seg, tc.target)
		if err != nil {
			t.Fatalf("security.MatchGlob(%q, %q): %v", tc.seg, tc.target, err)
		}
		matcher, err := pathalg.NewProtectedPathMatcher([]string{"/etc/" + tc.seg})
		if err != nil {
			t.Fatalf("pathalg.NewProtectedPathMatcher(/etc/%s): %v", tc.seg, err)
		}
		pm, err := matcher.Match("/etc/" + tc.target)
		if err != nil {
			t.Fatalf("matcher.Match(/etc/%s): %v", tc.target, err)
		}
		pathHit := pm.Matched()
		if secHit != tc.wantHit || pathHit != tc.wantHit {
			t.Errorf("glob %q vs %q: security=%v pathalg=%v want=%v", tc.seg, tc.target, secHit, pathHit, tc.wantHit)
		}
	}

	invalidSegs := []string{
		"[abc",
		"[",
		"[!",
		"[^",
		"[z-a]",
		"[9-0]",
		"bad\x00glob",
		"bad\u202eglob",
	}
	for _, seg := range invalidSegs {
		if err := security.ValidateGlob(seg); err == nil {
			t.Errorf("security.ValidateGlob(%q) succeeded, want error", seg)
		}
		if _, err := pathalg.NewProtectedPathMatcher([]string{"/etc/" + seg}); err == nil {
			t.Errorf("pathalg.NewProtectedPathMatcher(/etc/%s) succeeded, want error", seg)
		}
	}
}
