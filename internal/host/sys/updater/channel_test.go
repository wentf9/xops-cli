package updater

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
)

func TestChannelDetection_PackageManagersAndPrecedence(t *testing.T) {
	tmp := t.TempDir()
	homeDir, err := pathalg.ParseLocalDir(filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	stateDir, err := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("ParseLocalDir(state): %v", err)
	}

	cases := []struct {
		name    string
		exePath string
		goos    string
		wantCh  InstallChannel
		wantCmd string
		wantMgd bool
	}{
		{"homebrew_macos_arm", "/opt/homebrew/Cellar/xops/2.0.0/bin/xops", "darwin", ChannelHomebrew, "brew upgrade wentf9/tap/xops", true},
		{"homebrew_linuxbrew", "/home/alice/.linuxbrew/bin/xops", "linux", ChannelHomebrew, "brew upgrade wentf9/tap/xops", true},
		{"scoop_windows", `C:\Users\alice\scoop\apps\xops\current\xops.exe`, "windows", ChannelScoop, "scoop update xops", true},
		{"scoop_shims_windows", `C:\Users\alice\scoop\shims\xops.exe`, "windows", ChannelScoop, "scoop update xops", true},
		{"chocolatey_windows", `C:\ProgramData\chocolatey\bin\xops.exe`, "windows", ChannelChocolatey, "choco upgrade xops", true},
		{"winget_user_windows", `C:\Users\alice\AppData\Local\Microsoft\WinGet\Packages\wentf9.xops\xops.exe`, "windows", ChannelWinget, "winget upgrade xops", true},
		{"winget_machine_windows", `C:\Program Files\WinGet\Packages\wentf9.xops\xops.exe`, "windows", ChannelWinget, "winget upgrade xops", true},
		{"winget_links_windows", `C:\Users\alice\AppData\Local\Microsoft\WinGet\Links\xops.exe`, "windows", ChannelWinget, "winget upgrade xops", true},
		{"nix_store", "/nix/store/012345-xops-2.0.0/bin/xops", "linux", ChannelNix, "", true},
		{"freebsd_pkg", "/usr/local/bin/xops", "freebsd", ChannelPkg, "pkg upgrade xops", true},
		{"unknown_outside_home", "/opt/custom-tools/xops", "linux", ChannelUnknown, "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := NewUpgrader(Config{
				CurrentVersion:    "v2.0.0",
				ScopedFS:          osfs.NewScopedRootFS(),
				HomeDir:           homeDir,
				StateDir:          stateDir,
				TargetGOOS:        tc.goos,
				TargetGOARCH:      "amd64",
				ResolveExecutable: func() (string, error) { return tc.exePath, nil },
				ResolvePhysical:   func(p string) (string, error) { return p, nil },
				SystemRoot:        filepath.Join(tmp, "empty-sysroot"),
			})
			if err != nil {
				t.Fatalf("NewUpgrader: %v", err)
			}
			det, err := u.detectChannel()
			if err != nil {
				t.Fatalf("detectChannel: %v", err)
			}
			if det.Channel != tc.wantCh || det.Managed != tc.wantMgd || det.PackageManagerCommand != tc.wantCmd {
				t.Fatalf("got %+v, want ch=%q mgd=%v cmd=%q", det, tc.wantCh, tc.wantMgd, tc.wantCmd)
			}
		})
	}
}

func TestChannelDetection_LinuxSystemMarkerAndOSReleaseFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX system root path layout tested on Unix hosts")
	}
	tmp := t.TempDir()
	homeDir, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "home"))
	stateDir, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))
	assertLinuxChannelMarkers(t, homeDir, stateDir)
	assertLinuxOSReleaseFallback(t, homeDir, stateDir)
}

func assertLinuxChannelMarkers(t *testing.T, homeDir, stateDir pathalg.LocalDir) {
	t.Helper()
	markerCases := []struct {
		marker  string
		wantCh  InstallChannel
		wantCmd string
	}{
		{"apt\n", ChannelAPT, "sudo apt update && sudo apt upgrade xops"},
		{"rpm\n", ChannelRPM, "sudo dnf upgrade xops"},
		{"apk\n", ChannelAPK, "apk upgrade xops"},
		{"aur\n", ChannelAUR, "yay -S xops-bin"},
	}
	for _, tc := range markerCases {
		sysRoot := t.TempDir()
		chDir := filepath.Join(sysRoot, "usr", "share", "xops")
		if err := os.MkdirAll(chDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(chDir, "install-channel"), []byte(tc.marker), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		u := mustLinuxSystemUpgrader(t, homeDir, stateDir, sysRoot)
		det, err := u.detectChannel()
		if err != nil || !det.Managed || det.Channel != tc.wantCh || det.PackageManagerCommand != tc.wantCmd {
			t.Fatalf("marker %q: got (%+v, %v), want ch=%q cmd=%q", tc.marker, det, err, tc.wantCh, tc.wantCmd)
		}
	}
}

func assertLinuxOSReleaseFallback(t *testing.T, homeDir, stateDir pathalg.LocalDir) {
	t.Helper()
	osRelCases := []struct {
		content string
		wantCh  InstallChannel
	}{
		{"ID=ubuntu\nID_LIKE=debian\n", ChannelAPT},
		{"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", ChannelRPM},
		{"ID=alpine\n", ChannelAPK},
		{"ID=arch\n", ChannelAUR},
		{"ID=customlinux\n", ChannelUnknown},
	}
	for _, tc := range osRelCases {
		sysRoot := t.TempDir()
		etcDir := filepath.Join(sysRoot, "etc")
		if err := os.MkdirAll(etcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(etcDir, "os-release"), []byte(tc.content), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		u := mustLinuxSystemUpgrader(t, homeDir, stateDir, sysRoot)
		det, err := u.detectChannel()
		if err != nil || !det.Managed || det.Channel != tc.wantCh {
			t.Fatalf("os-release %q: got (%+v, %v), want managed=true ch=%q", tc.content, det, err, tc.wantCh)
		}
	}
}

func mustLinuxSystemUpgrader(t *testing.T, homeDir, stateDir pathalg.LocalDir, sysRoot string) *Upgrader {
	t.Helper()
	u, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        "linux",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return "/usr/bin/xops", nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		SystemRoot:        sysRoot,
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}
	return u
}

func TestChannelDetection_ReceiptAndUserFallbackAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	homePath := filepath.Join(tmp, "home")
	statePath := filepath.Join(tmp, "state")
	customBin := filepath.Join(tmp, "custom-bin", "xops")
	if err := os.MkdirAll(filepath.Dir(customBin), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	homeDir, _ := pathalg.ParseLocalDir(homePath)
	stateDir, _ := pathalg.ParseLocalDir(statePath)

	u, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        runtime.GOOS,
		TargetGOARCH:      runtime.GOARCH,
		ResolveExecutable: func() (string, error) { return customBin, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}

	rec := InstallReceipt{
		SchemaVersion:    ReceiptSchemaVersion,
		InstallMethod:    ReceiptInstallMethodScript,
		Repo:             "custom/xops-cli",
		InstallDir:       filepath.Dir(customBin),
		BinaryPath:       customBin,
		InstalledVersion: "v2.0.0",
		InstalledAt:      "2026-12-08T05:00:00Z",
	}
	if err := u.writeReceipt(rec); err != nil {
		t.Fatalf("writeReceipt: %v", err)
	}
	assertUnixReceiptPerms(t, statePath)

	det, err := u.detectChannel()
	if err != nil || det.Channel != ChannelScript || det.Managed || det.Receipt == nil || det.Receipt.Repo != "custom/xops-cli" {
		t.Fatalf("receipt match failed: det=%+v err=%v", det, err)
	}

	assertHomebrewOverridesReceipt(t, u, rec, homeDir, stateDir)
	assertUserDirFallback(t, homePath, homeDir, stateDir)
}

func assertUnixReceiptPerms(t *testing.T, statePath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	stDir, err := os.Stat(statePath)
	if err != nil || stDir.Mode().Perm() != 0o700 {
		t.Fatalf("stateDir perm = %o (err=%v), want 0700", stDir.Mode().Perm(), err)
	}
	stRec, err := os.Stat(filepath.Join(statePath, ReceiptFileName))
	if err != nil || stRec.Mode().Perm() != 0o600 {
		t.Fatalf("receipt perm = %o (err=%v), want 0600", stRec.Mode().Perm(), err)
	}
}

func assertHomebrewOverridesReceipt(t *testing.T, u *Upgrader, rec InstallReceipt, homeDir, stateDir pathalg.LocalDir) {
	t.Helper()
	brewBin := "/opt/homebrew/Cellar/xops/2.0.0/bin/xops"
	rec.BinaryPath = brewBin
	if err := u.writeReceipt(rec); err != nil {
		t.Fatalf("writeReceipt(brew): %v", err)
	}
	uBrew, _ := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        "darwin",
		TargetGOARCH:      "arm64",
		ResolveExecutable: func() (string, error) { return brewBin, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
	})
	detBrew, err := uBrew.detectChannel()
	if err != nil || detBrew.Channel != ChannelHomebrew || !detBrew.Managed {
		t.Fatalf("homebrew must take precedence over receipt: det=%+v err=%v", detBrew, err)
	}
}

func assertUserDirFallback(t *testing.T, homePath string, homeDir, stateDir pathalg.LocalDir) {
	t.Helper()
	userBin := filepath.Join(homePath, ".local", "bin", "xops")
	uUser, _ := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        "linux",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return userBin, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
	})
	detUser, err := uUser.detectChannel()
	if err != nil || detUser.Channel != ChannelScript || detUser.Managed {
		t.Fatalf("user-dir fallback failed: det=%+v err=%v", detUser, err)
	}
}

func TestChannelDetection_SymlinkedOSReleaseAndUsrLibFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinked /etc/os-release tested on Unix hosts")
	}
	tmp := t.TempDir()
	homeDir, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "home"))
	stateDir, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))

	sysRoot := t.TempDir()
	etcDir := filepath.Join(sysRoot, "etc")
	usrLibDir := filepath.Join(sysRoot, "usr", "lib")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(etc): %v", err)
	}
	if err := os.MkdirAll(usrLibDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(usr/lib): %v", err)
	}
	if err := os.WriteFile(filepath.Join(usrLibDir, "os-release"), []byte("ID=debian\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(usr/lib/os-release): %v", err)
	}
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(etcDir, "os-release")); err != nil {
		t.Fatalf("Symlink(etc/os-release): %v", err)
	}
	uReal, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        "linux",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return "/usr/bin/xops", nil },
		SystemRoot:        sysRoot,
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}
	det, err := uReal.detectChannel()
	if err != nil || !det.Managed || det.Channel != ChannelAPT || det.PackageManagerCommand != "sudo apt update && sudo apt upgrade xops" {
		t.Fatalf("symlinked etc/os-release failed: det=%+v err=%v", det, err)
	}

	uFallback := mustLinuxSystemUpgrader(t, homeDir, stateDir, sysRoot)
	detFB, err := uFallback.detectChannel()
	if err != nil || !detFB.Managed || detFB.Channel != ChannelAPT {
		t.Fatalf("usr/lib/os-release direct fallback failed: det=%+v err=%v", detFB, err)
	}

	assertCustomSymlinkedOSRelease(t, homeDir, stateDir)
}

func assertCustomSymlinkedOSRelease(t *testing.T, homeDir, stateDir pathalg.LocalDir) {
	t.Helper()
	customRoot := t.TempDir()
	customEtc := filepath.Join(customRoot, "etc")
	if err := os.MkdirAll(customEtc, 0o755); err != nil {
		t.Fatalf("MkdirAll(custom etc): %v", err)
	}
	if err := os.WriteFile(filepath.Join(customEtc, "alpine-release-meta"), []byte("ID=alpine\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink("alpine-release-meta", filepath.Join(customEtc, "os-release")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	uCustom, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		TargetGOOS:        "linux",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return "/usr/bin/xops", nil },
		SystemRoot:        customRoot,
	})
	if err != nil {
		t.Fatalf("NewUpgrader(custom): %v", err)
	}
	detAlpine, err := uCustom.detectChannel()
	if err != nil || !detAlpine.Managed || detAlpine.Channel != ChannelAPK || detAlpine.PackageManagerCommand != "apk upgrade xops" {
		t.Fatalf("custom symlinked os-release failed: det=%+v err=%v", detAlpine, err)
	}
}

func TestChannelDetection_CustomEnvPMRootsAndSymlinkedHome(t *testing.T) {
	tmp := t.TempDir()
	homePath := filepath.Join(tmp, "home")
	stateDir, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))
	homeDir, _ := pathalg.ParseLocalDir(homePath)

	envCases := []struct {
		name    string
		env     map[string]string
		exePath string
		wantCh  InstallChannel
		wantCmd string
	}{
		{
			name:    "custom_scoop_under_home",
			env:     map[string]string{"SCOOP": filepath.Join(homePath, "my-scoop")},
			exePath: filepath.Join(homePath, "my-scoop", "apps", "xops", "current", "xops.exe"),
			wantCh:  ChannelScoop,
			wantCmd: "scoop update xops",
		},
		{
			name:    "custom_scoop_global",
			env:     map[string]string{"SCOOP_GLOBAL": filepath.Join(homePath, "global-tools")},
			exePath: filepath.Join(homePath, "global-tools", "shims", "xops.exe"),
			wantCh:  ChannelScoop,
			wantCmd: "scoop update xops",
		},
		{
			name:    "custom_chocolatey_under_home",
			env:     map[string]string{"ChocolateyInstall": filepath.Join(homePath, "choco-root")},
			exePath: filepath.Join(homePath, "choco-root", "bin", "xops.exe"),
			wantCh:  ChannelChocolatey,
			wantCmd: "choco upgrade xops",
		},
	}
	for _, tc := range envCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := NewUpgrader(Config{
				CurrentVersion:    "v2.0.0",
				ScopedFS:          osfs.NewScopedRootFS(),
				Env:               mapEnvPort{vals: tc.env, home: homePath},
				HomeDir:           homeDir,
				StateDir:          stateDir,
				TargetGOOS:        "windows",
				TargetGOARCH:      "amd64",
				ResolveExecutable: func() (string, error) { return tc.exePath, nil },
				ResolvePhysical:   func(p string) (string, error) { return p, nil },
				SystemRoot:        filepath.Join(tmp, "empty-sysroot"),
			})
			if err != nil {
				t.Fatalf("NewUpgrader: %v", err)
			}
			det, err := u.detectChannel()
			if err != nil || !det.Managed || det.Channel != tc.wantCh || det.PackageManagerCommand != tc.wantCmd {
				t.Fatalf("%s: got (%+v, %v), want managed=true ch=%q cmd=%q", tc.name, det, err, tc.wantCh, tc.wantCmd)
			}
		})
	}

	assertWindowsShortPathsAndWingetLinks(t, tmp, stateDir)
	assertSymlinkedHomeChannel(t, tmp, stateDir)
}

func assertWindowsShortPathsAndWingetLinks(t *testing.T, tmp string, stateDir pathalg.LocalDir) {
	t.Helper()
	winShortHome, _ := pathalg.ParseLocalDir(filepath.Join(tmp, "other-home"))
	shortLocalAppData := `C:\Users\RUNNER~1\AppData\Local`
	longLocalAppData := `C:\Users\runneradmin\AppData\Local`
	longExe := `C:\Users\runneradmin\AppData\Local\Programs\xops\xops.exe`
	uWinShort, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		Env:               mapEnvPort{vals: map[string]string{"LOCALAPPDATA": shortLocalAppData}},
		HomeDir:           winShortHome,
		StateDir:          stateDir,
		TargetGOOS:        "windows",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return longExe, nil },
		ResolvePhysical:   mapSinglePhysical(shortLocalAppData, longLocalAppData),
	})
	if err != nil {
		t.Fatalf("NewUpgrader(winShort): %v", err)
	}
	if det, dErr := uWinShort.detectChannel(); dErr != nil || det.Managed || det.Channel != ChannelScript {
		t.Fatalf("Windows 8.3 short LOCALAPPDATA must match ChannelScript: det=%+v err=%v", det, dErr)
	}

	shortScoop := `C:\Users\RUNNER~1\my-scoop`
	longScoop := `C:\Users\runneradmin\my-scoop`
	uShortScoop, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		Env:               mapEnvPort{vals: map[string]string{"SCOOP": shortScoop}},
		HomeDir:           winShortHome,
		StateDir:          stateDir,
		TargetGOOS:        "windows",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return longScoop + `\apps\xops\current\xops.exe`, nil },
		ResolvePhysical:   mapSinglePhysical(shortScoop, longScoop),
	})
	if err != nil {
		t.Fatalf("NewUpgrader(shortScoop): %v", err)
	}
	if det, dErr := uShortScoop.detectChannel(); dErr != nil || !det.Managed || det.Channel != ChannelScoop {
		t.Fatalf("8.3 short SCOOP env root must detect ChannelScoop: det=%+v err=%v", det, dErr)
	}

	uWingetLinkErr, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           winShortHome,
		StateDir:          stateDir,
		TargetGOOS:        "windows",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return `C:\Users\alice\AppData\Local\Microsoft\WinGet\Links\xops.exe`, nil },
		ResolvePhysical:   func(string) (string, error) { return "", os.ErrPermission },
	})
	if err != nil {
		t.Fatalf("NewUpgrader(wingetLinkErr): %v", err)
	}
	if det, dErr := uWingetLinkErr.detectChannel(); dErr != nil || !det.Managed || det.Channel != ChannelWinget {
		t.Fatalf("WinGet link with resolvePhysical error must still detect ChannelWinget: det=%+v err=%v", det, dErr)
	}
}

func mapSinglePhysical(from, to string) func(string) (string, error) {
	return func(p string) (string, error) {
		if p == from {
			return to, nil
		}
		return p, nil
	}
}

func assertSymlinkedHomeChannel(t *testing.T, tmp string, stateDir pathalg.LocalDir) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	realHome := filepath.Join(tmp, "usr", "home", "alice")
	linkHome := filepath.Join(tmp, "home-symlink")
	realBin := filepath.Join(realHome, ".local", "bin", "xops")
	if err := os.MkdirAll(filepath.Dir(realBin), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(realHome, linkHome); err != nil {
		t.Fatalf("Symlink(home): %v", err)
	}
	linkHomeDir, err := pathalg.ParseLocalDir(linkHome)
	if err != nil {
		t.Fatalf("ParseLocalDir(linkHome): %v", err)
	}
	uSymHome, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           linkHomeDir,
		StateDir:          stateDir,
		TargetGOOS:        "freebsd",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return filepath.Join(linkHome, ".local", "bin", "xops"), nil },
	})
	if err != nil {
		t.Fatalf("NewUpgrader(symHome): %v", err)
	}
	if det, dErr := uSymHome.detectChannel(); dErr != nil || det.Managed || det.Channel != ChannelScript {
		t.Fatalf("symlinked $HOME must match ChannelScript: det=%+v err=%v", det, dErr)
	}
}

func TestChannelDetection_EnvPMHardeningAndBareDriveHome(t *testing.T) {
	tmp := t.TempDir()
	homePath := filepath.Join(tmp, "home")
	homeDir, err := pathalg.ParseLocalDir(homePath)
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	stateDir, err := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatalf("ParseLocalDir(state): %v", err)
	}
	sysRoot := filepath.Join(tmp, "empty-sysroot")

	assertRelativeEnvPMIgnoredOnWindows(t, homePath, homeDir, stateDir, sysRoot)
	assertEnvPMIgnoredOnNonWindows(t, homePath, homeDir, stateDir, sysRoot)
	assertBareDriveRootHomeRejected(t, stateDir, sysRoot)
}

func assertRelativeEnvPMIgnoredOnWindows(t *testing.T, homePath string, homeDir, stateDir pathalg.LocalDir, sysRoot string) {
	t.Helper()
	exePath := filepath.Join(homePath, ".local", "bin", "xops.exe")
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"scoop_dot", map[string]string{"SCOOP": "."}},
		{"scoop_dotdot", map[string]string{"SCOOP": ".."}},
		{"scoop_rel_dir", map[string]string{"SCOOP": "bin"}},
		{"scoop_drive_rel", map[string]string{"SCOOP": "C:scoop"}},
		{"choco_dot", map[string]string{"ChocolateyInstall": "."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := NewUpgrader(Config{
				CurrentVersion:    "v2.0.0",
				ScopedFS:          osfs.NewScopedRootFS(),
				Env:               mapEnvPort{vals: tc.env, home: homePath},
				HomeDir:           homeDir,
				StateDir:          stateDir,
				TargetGOOS:        "windows",
				TargetGOARCH:      "amd64",
				ResolveExecutable: func() (string, error) { return exePath, nil },
				ResolvePhysical: func(p string) (string, error) {
					if p == "." || p == ".." || p == "bin" || p == "C:scoop" {
						return homePath, nil
					}
					return p, nil
				},
				SystemRoot: sysRoot,
			})
			if err != nil {
				t.Fatalf("NewUpgrader: %v", err)
			}
			det, err := u.detectChannel()
			if err != nil || det.Managed || det.Channel != ChannelScript {
				t.Fatalf("%s: relative env must be ignored (got det=%+v err=%v, want script unmanaged)", tc.name, det, err)
			}
		})
	}
}

func assertEnvPMIgnoredOnNonWindows(t *testing.T, homePath string, homeDir, stateDir pathalg.LocalDir, sysRoot string) {
	t.Helper()
	exePath := filepath.Join(homePath, ".local", "bin", "xops")
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		t.Run("scoop_ignored_on_"+goos, func(t *testing.T) {
			u, err := NewUpgrader(Config{
				CurrentVersion:    "v2.0.0",
				ScopedFS:          osfs.NewScopedRootFS(),
				Env:               mapEnvPort{vals: map[string]string{"SCOOP": homePath, "ChocolateyInstall": homePath}, home: homePath},
				HomeDir:           homeDir,
				StateDir:          stateDir,
				TargetGOOS:        goos,
				TargetGOARCH:      "amd64",
				ResolveExecutable: func() (string, error) { return exePath, nil },
				ResolvePhysical:   func(p string) (string, error) { return p, nil },
				SystemRoot:        sysRoot,
			})
			if err != nil {
				t.Fatalf("NewUpgrader: %v", err)
			}
			det, err := u.detectChannel()
			if err != nil || det.Managed || det.Channel != ChannelScript {
				t.Fatalf("goos=%s: Windows PM env vars must be ignored (got det=%+v err=%v, want script unmanaged)", goos, det, err)
			}
		})
	}
}

func assertBareDriveRootHomeRejected(t *testing.T, stateDir pathalg.LocalDir, sysRoot string) {
	t.Helper()
	driveHome, err := pathalg.ParseLocalDir(`C:\`)
	if err != nil {
		t.Fatalf("ParseLocalDir(C:\\): %v", err)
	}
	uWin, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           driveHome,
		StateDir:          stateDir,
		TargetGOOS:        "windows",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return `C:\Tools\xops.exe`, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		SystemRoot:        sysRoot,
	})
	if err != nil {
		t.Fatalf("NewUpgrader(driveHome): %v", err)
	}
	if det, dErr := uWin.detectChannel(); dErr != nil || det.Managed || det.Channel != ChannelUnknown {
		t.Fatalf("bare drive-root USERPROFILE=C:\\ must not match ChannelScript: det=%+v err=%v", det, dErr)
	}

	rootHome, err := pathalg.ParseLocalDir("/")
	if err != nil {
		t.Fatalf("ParseLocalDir(/): %v", err)
	}
	uUnix, err := NewUpgrader(Config{
		CurrentVersion:    "v2.0.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		HomeDir:           rootHome,
		StateDir:          stateDir,
		TargetGOOS:        "linux",
		TargetGOARCH:      "amd64",
		ResolveExecutable: func() (string, error) { return "/opt/custom/xops", nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		SystemRoot:        sysRoot,
	})
	if err != nil {
		t.Fatalf("NewUpgrader(rootHome): %v", err)
	}
	if det, dErr := uUnix.detectChannel(); dErr != nil || det.Managed || det.Channel != ChannelUnknown {
		t.Fatalf("bare POSIX root HOME=/ must not match ChannelScript: det=%+v err=%v", det, dErr)
	}
}

func TestChannelPathHelpers_StrictASCIIFold(t *testing.T) {
	if !pathsMatch(`C:\Users\Ops\xops.exe`, "c:/users/ops/xops.exe", true) {
		t.Fatal("pathsMatch must match ASCII case variations when foldCase=true")
	}
	if pathsMatch("C:\\Users\\\u017Fecret\\xops.exe", `C:\Users\secret\xops.exe`, true) {
		t.Fatal("pathsMatch must NOT fold Long S U+017F to ASCII 's'")
	}
	if pathsMatch("C:\\Users\\\u212A\\xops.exe", `C:\Users\k\xops.exe`, true) {
		t.Fatal("pathsMatch must NOT fold Kelvin U+212A to ASCII 'k'")
	}

	if !isPathUnderPrefix(`C:\Users\Ops\bin\xops.exe`, `c:\users\ops`, true) {
		t.Fatal("isPathUnderPrefix must match ASCII case variations when foldCase=true")
	}
	if isPathUnderPrefix("C:\\Users\\\u212A\\xops.exe", `C:\Users\k`, true) {
		t.Fatal("isPathUnderPrefix must NOT fold Kelvin U+212A to ASCII 'k'")
	}
	if isPathUnderPrefix("C:\\Users\\\u0130\\xops.exe", "C:\\Users\\i\u0307", true) {
		t.Fatal("isPathUnderPrefix must NOT fold dotted capital I U+0130 via Unicode ToLower")
	}

	if got := normalizeMatchPath("/Cellar/xops/bin"); got != "/cellar/xops/bin" {
		t.Fatalf("normalizeMatchPath ASCII = %q, want /cellar/xops/bin", got)
	}
	if got := normalizeMatchPath("C:\\\u212A\\bin"); got == "c:/k/bin" {
		t.Fatalf("normalizeMatchPath must NOT fold Kelvin U+212A to 'k', got %q", got)
	}
	if got := normalizeMatchPath("C:\\\u0130\\bin"); got == "c:/i\u0307/bin" {
		t.Fatalf("normalizeMatchPath must NOT fold dotted capital I U+0130 via Unicode ToLower, got %q", got)
	}
}
