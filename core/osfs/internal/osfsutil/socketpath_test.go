package osfsutil

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestRelSegmentsUnderRoot(t *testing.T) {
	cases := []struct {
		name      string
		root      string
		target    string
		isWin     bool
		want      []string
		wantError bool
	}{
		{"unix_equal", "/var/xops", "/var/xops", false, nil, false},
		{"unix_nested", "/var/xops", "/var/xops/sub/nested", false, []string{"sub", "nested"}, false},
		{"unix_prefix_collision", "/var/xops", "/var/xops2/sub", false, nil, true},
		{"unix_outside", "/var/xops", "/tmp/other", false, nil, true},
		{"unix_dotdot", "/var/xops", "/var/xops/../escape", false, nil, true},
		{"unix_root_rejected", "/", "/tmp", false, nil, true},
		{"win_equal_ci", `C:\Users\Ops\Sandbox`, `c:\users\ops\sandbox`, true, nil, false},
		{"win_nested_longprefix", `\\?\C:\Users\Ops\Sandbox`, `C:\users\ops\sandbox\sub\a`, true, []string{"sub", "a"}, false},
		{"win_drive_mismatch", `C:\Sandbox`, `D:\Sandbox\sub`, true, nil, true},
		{"win_prefix_collision", `C:\Sandbox`, `C:\Sandbox2\sub`, true, nil, true},
		{"win_root_rejected", `C:\`, `C:\sub`, true, nil, true},
		{"win_kelvin_sign_no_fold", `C:\k`, "C:\\\u212A\\evil", true, nil, true},
		{"win_long_s_no_fold", `C:\sandbox`, "C:\\\u017Fandbox\\evil", true, nil, true},
	}
	for _, tc := range cases {
		got, err := RelSegmentsUnderRoot(tc.root, tc.target, tc.isWin, ports.ErrPermissionDenied)
		if tc.wantError {
			if !errors.Is(err, ports.ErrPermissionDenied) {
				t.Fatalf("%s: 期望 ErrPermissionDenied，实际 got=%v err=%v", tc.name, got, err)
			}
			continue
		}
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatalf("%s: got=(%v, %v), want=(%v, nil)", tc.name, got, err, tc.want)
		}
	}
}
