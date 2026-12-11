package pathalg

import (
	"errors"
	"testing"
)

func TestValidateWinSFTPCallerPath(t *testing.T) {
	validPaths := []string{
		"/", "/C:", "/C:/Users/alice/app.txt", "C:/Users/alice", "c:/temp",
		"relative/file.txt", "/var/log/app.log",
	}
	for _, raw := range validPaths {
		p, err := ParseRemotePath(raw)
		if err != nil {
			t.Fatalf("ParseRemotePath(%q): %v", raw, err)
		}
		if err := ValidateWinSFTPCallerPath(p); err != nil {
			t.Errorf("ValidateWinSFTPCallerPath(%q) unexpected error: %v", raw, err)
		}
	}
	invalidPaths := []string{
		`C:\Users\alice`, `/Device/HarddiskVolume1/a`, `/DosDevices/C:/a`,
		`/GLOBALROOT/Device/a`, `/Global??/C:/a`, `/??/C:/a`, `/?/C:/a`,
		`/Volume{1234}/a`, `C:relative.txt`, `/C:relative.txt`,
		`/C:/tmp/file.txt:stream`, `file.txt:$DATA`,
	}
	for _, raw := range invalidPaths {
		p, err := ParseRemotePath(raw)
		if err != nil {
			t.Fatalf("ParseRemotePath(%q): %v", raw, err)
		}
		if err := ValidateWinSFTPCallerPath(p); !errors.Is(err, ErrInvalidRemotePath) {
			t.Errorf("ValidateWinSFTPCallerPath(%q) = %v, want ErrInvalidRemotePath", raw, err)
		}
	}
	if err := ValidateWinSFTPCallerPath(RemotePath{}); !errors.Is(err, ErrInvalidRemotePath) {
		t.Errorf("zero RemotePath = %v, want ErrInvalidRemotePath", err)
	}
}

func TestWinSFTPAndSysFSPredicates(t *testing.T) {
	if !HasCleanWinDrivePrefix("C:") || !HasCleanWinDrivePrefix("d:/tmp") || HasCleanWinDrivePrefix("C:foo") || HasCleanWinDrivePrefix("1:/a") {
		t.Error("HasCleanWinDrivePrefix mismatch")
	}
	if !HasDisallowedWinSFTPLeadingSeg("/device/x") || !HasDisallowedWinSFTPLeadingSeg("volume{abc}/x") || HasDisallowedWinSFTPLeadingSeg("/C:/Windows") {
		t.Error("HasDisallowedWinSFTPLeadingSeg mismatch")
	}
	sysP, _ := ParseRemotePath("/sys/class/net/lo/mtu")
	procP, _ := ParseRemotePath("/proc/cpuinfo")
	etcP, _ := ParseRemotePath("/etc/hosts")
	if !IsLinuxSysFSPath(sysP) || IsLinuxSysFSPath(procP) || IsLinuxSysFSPath(RemotePath{}) {
		t.Error("IsLinuxSysFSPath mismatch")
	}
	if !IsLinuxProcFSPath(procP) || IsLinuxProcFSPath(etcP) || IsLinuxProcFSPath(RemotePath{}) {
		t.Error("IsLinuxProcFSPath mismatch")
	}
	if !IsSysFSPageSize(4096) || !IsSysFSPageSize(16384) || !IsSysFSPageSize(65536) || IsSysFSPageSize(1024) {
		t.Error("IsSysFSPageSize mismatch")
	}
	if !HasWindowsDrivePrefix("C:/a") || !HasWindowsDrivePrefix("z:rel") || HasWindowsDrivePrefix("/a") {
		t.Error("HasWindowsDrivePrefix mismatch")
	}
	if !IsWindowsReservedDeviceStem("CON") || !IsWindowsReservedDeviceStem("nul.txt") || !IsWindowsReservedDeviceStem("COM\u00b2") || IsWindowsReservedDeviceStem("config") {
		t.Error("IsWindowsReservedDeviceStem mismatch")
	}
}

func TestLocalDirSplitParent(t *testing.T) {
	splittable := []struct {
		raw        string
		wantParent string
		wantChild  string
	}{
		{"/vault", "/", "vault"},
		{"/var/lib/xops", "/var/lib", "xops"},
		{"C:/vault", "C:/", "vault"},
		{`c:\Users\alice\.xops`, "C:/Users/alice", ".xops"},
		{"vault", ".", "vault"},
		{"sub/vault", "sub", "vault"},
		{"./a:b", ".", "a:b"},
		{"./a:b/sub", "./a:b", "sub"},
	}
	for _, tc := range splittable {
		assertSplitParentCase(t, tc.raw, tc.wantParent, tc.wantChild)
	}
	for _, raw := range []string{"/", "C:/", "."} {
		d, err := ParseLocalDir(raw)
		if err != nil {
			t.Fatalf("ParseLocalDir(%q): %v", raw, err)
		}
		if p, c, ok := d.SplitParent(); ok || p.IsValid() || c.IsValid() {
			t.Errorf("SplitParent(%q) = (%q, %q, %v), want false", raw, p, c, ok)
		}
	}
	if _, _, ok := (LocalDir{}).SplitParent(); ok {
		t.Error("zero LocalDir.SplitParent must return false")
	}
}

func assertSplitParentCase(t *testing.T, raw, wantParent, wantChild string) {
	t.Helper()
	d, err := ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", raw, err)
	}
	parent, child, ok := d.SplitParent()
	if !ok || !parent.IsValid() || !child.IsValid() {
		t.Fatalf("SplitParent(%q) = (%v, %v, %v), want valid split", raw, parent, child, ok)
	}
	if parent.String() != wantParent || child.String() != wantChild {
		t.Errorf("SplitParent(%q) = (%q, %q), want (%q, %q)", raw, parent.String(), child.String(), wantParent, wantChild)
	}
	rejoined, err := parent.JoinDest(child)
	if err != nil || !rejoined.Equal(d) {
		t.Errorf("JoinDest round-trip for %q: got (%q, %v), want %q", raw, rejoined.String(), err, d.String())
	}
}
