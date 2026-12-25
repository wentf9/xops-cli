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

func TestWinSFTPNamespaceParityRegressions(t *testing.T) {
	callerBad := []string{
		"/GLOBAL/foo", "GLOBAL/foo", "../Device/HarddiskVolume1",
		"../../GLOBALROOT/Device/x", "../Global??/C:/Windows",
		"../GLOBAL/C:/Windows", "../DosDevices/C:/Windows",
		"../??/C:/Windows", "../?/C:/Windows", "../Volume{1234}/a",
	}
	for _, raw := range callerBad {
		if !HasDisallowedWinSFTPLeadingSeg(raw) {
			t.Errorf("HasDisallowedWinSFTPLeadingSeg(%q) = false, want true", raw)
		}
		p, err := ParseRemotePath(raw)
		if err != nil {
			t.Fatalf("ParseRemotePath(%q): %v", raw, err)
		}
		if err := ValidateWinSFTPCallerPath(p); !errors.Is(err, ErrInvalidRemotePath) {
			t.Errorf("ValidateWinSFTPCallerPath(%q) = %v, want ErrInvalidRemotePath", raw, err)
		}
	}
	for _, okRaw := range []string{"../../../Windows/System32", "/C:/Users/Device/a", "..", "/Do\u017fDevices/a"} {
		if HasDisallowedWinSFTPLeadingSeg(okRaw) {
			t.Errorf("HasDisallowedWinSFTPLeadingSeg(%q) = true, want false", okRaw)
		}
	}

	for _, badSym := range []string{`/?/C:/Windows`, `\?\C:\Windows`, `/GLOBAL/C:/Windows`, `\GLOBAL\C:\Windows`, `\Global??\C:\Windows`} {
		if !HasDisallowedWinSFTPSymlinkPrefix(badSym) {
			t.Errorf("HasDisallowedWinSFTPSymlinkPrefix(%q) = false, want true", badSym)
		}
	}
	if HasDisallowedWinSFTPSymlinkPrefix(`\Do` + "\u017f" + `Devices\C:\Windows`) {
		t.Error("HasDisallowedWinSFTPSymlinkPrefix must use strict ASCII fold")
	}

	unmappable := []string{
		`\GLOBALROOT\Device\HarddiskVolume1\a`, `\GLOBALROOT`,
		`\Volume{1234}\a`, `/Volume{1234}/a`,
		`\DosDevices\C:\a`, `DosDevices\C:\a`,
		`\Global??\C:\a`, `Global??\C:\a`,
		`\GLOBAL\C:\a`, `GLOBAL\C:\a`,
		`\??\C:\a`, `??\C:\a`, `\?\C:\a`, `?\C:\a`,
		`Device`, `//?/C:/a`, `//./PhysicalDrive0`, `\\??\C:\a`,
	}
	for _, target := range unmappable {
		if !IsUnmappableWin32LinkTarget(target) {
			t.Errorf("IsUnmappableWin32LinkTarget(%q) = false, want true", target)
		}
	}
	for _, okTarget := range []string{`C:\Sandbox\a`, `\\srv\share\sub`, `\Sandbox\sub`, `..\sandbox\sub`, `Do` + "\u017f" + `Devices\a`} {
		if IsUnmappableWin32LinkTarget(okTarget) {
			t.Errorf("IsUnmappableWin32LinkTarget(%q) = true, want false", okTarget)
		}
	}
}
