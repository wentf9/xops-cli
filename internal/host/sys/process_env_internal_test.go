package sys

import (
	"slices"
	"testing"
)

func TestMergeProcessEnvPreservesSpecialVarsAndOverridePrecedence(t *testing.T) {
	base := []string{"=C:=C:\\work", "Path=C:\\old", "KEEP=1"}
	got := mergeProcessEnv(base, map[string]string{
		"PATH": "C:\\new",
		"A":    "alpha",
	})
	want := []string{"=C:=C:\\work", "Path=C:\\old", "KEEP=1", "A=alpha", "PATH=C:\\new"}
	if !slices.Equal(got, want) {
		t.Fatalf("mergeProcessEnv = %v, 期望 %v", got, want)
	}
	if !slices.Equal(base, []string{"=C:=C:\\work", "Path=C:\\old", "KEEP=1"}) {
		t.Fatalf("mergeProcessEnv 不得修改原 base 切片: %v", base)
	}
}
