package apply_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func TestSplitScopedFilePath_RelativeAnchoringAndNeverCWD(t *testing.T) {
	posixBase := mustLocalDir(t, "/isolated/non-cwd/work/current")
	posixHome := mustLocalDir(t, "/home/alice")
	winBase := mustLocalDir(t, `C:\Users\alice\legacy\current`)
	winHome := mustLocalDir(t, `C:\Users\alice`)

	cases := []struct {
		name     string
		raw      string
		base     pathalg.LocalDir
		home     pathalg.LocalDir
		wantDir  string
		wantFile string
	}{
		{"posix_dot_slash", "./xops_config.yaml", posixBase, posixHome, "/isolated/non-cwd/work/current", "xops_config.yaml"},
		{"posix_parent_rel", "../old/xops_config.yaml", posixBase, posixHome, "/isolated/non-cwd/work/old", "xops_config.yaml"},
		{"posix_dot_sub_key", "./sub/credentials.key", posixBase, posixHome, "/isolated/non-cwd/work/current/sub", "credentials.key"},
		{"posix_dot_credentials", "./credentials", posixBase, posixHome, "/isolated/non-cwd/work/current", "credentials"},
		{"posix_win_rel_sep", `sub\credentials`, posixBase, posixHome, "/isolated/non-cwd/work/current/sub", "credentials"},
		{"posix_tilde_key", "~/keys/id_ed25519", posixBase, posixHome, "/home/alice/keys", "id_ed25519"},
		{"posix_tilde_backslash", `~\keys\id_ed25519`, posixBase, posixHome, "/home/alice/keys", "id_ed25519"},
		{"posix_abs_clean", "/etc/xops/sub/../xops_config.yaml", posixBase, posixHome, "/etc/xops", "xops_config.yaml"},
		{"posix_root_file", "/xops_config.yaml", posixBase, posixHome, "/", "xops_config.yaml"},
		{"win_rel_backslash", `sub\credentials`, winBase, winHome, "C:/Users/alice/legacy/current/sub", "credentials"},
		{"win_parent_rel", `..\old\xops_config.yaml`, winBase, winHome, "C:/Users/alice/legacy/old", "xops_config.yaml"},
		{"win_tilde_key", `~\keys\id_ed25519`, winBase, winHome, "C:/Users/alice/keys", "id_ed25519"},
		{"win_abs_drive", `d:\xops\sub\..\config.yaml`, winBase, winHome, "D:/xops", "config.yaml"},
		{"win_drive_root_file", `C:\config.yaml`, winBase, winHome, "C:/", "config.yaml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotDir, gotFile, err := apply.SplitScopedFilePath(tc.raw, tc.base, tc.home)
			if err != nil {
				t.Fatalf("SplitScopedFilePath(%q) 意外失败: %v", tc.raw, err)
			}
			if !gotDir.IsAbs() {
				t.Fatalf("SplitScopedFilePath(%q) 父目录必须严格为绝对路径: got=%q kind=%s", tc.raw, gotDir.String(), gotDir.Kind())
			}
			if gotDir.String() != tc.wantDir || gotFile.String() != tc.wantFile {
				t.Fatalf("SplitScopedFilePath(%q) = (%q, %q), want (%q, %q)", tc.raw, gotDir.String(), gotFile.String(), tc.wantDir, tc.wantFile)
			}
		})
	}
}

func TestResolvePathUnderBase_FilesDirsAndRejectsInvalid(t *testing.T) {
	posixBase := mustLocalDir(t, "/isolated/non-cwd/src")
	posixHome := mustLocalDir(t, "/home/bob")
	winBase := mustLocalDir(t, `C:\work\src`)
	winHome := mustLocalDir(t, `C:\Users\bob`)

	var zeroDir pathalg.LocalDir
	okCases := []struct {
		raw  string
		base pathalg.LocalDir
		home pathalg.LocalDir
		want string
	}{
		{"./credentials", posixBase, posixHome, "/isolated/non-cwd/src/credentials"},
		{"../shared/vault", posixBase, posixHome, "/isolated/non-cwd/shared/vault"},
		{".", posixBase, posixHome, "/isolated/non-cwd/src"},
		{`sub\credentials`, posixBase, posixHome, "/isolated/non-cwd/src/sub/credentials"},
		{`sub\credentials`, winBase, winHome, "C:/work/src/sub/credentials"},
		{"~/keys/id_ed25519", posixBase, posixHome, "/home/bob/keys/id_ed25519"},
		{"~", posixBase, posixHome, "/home/bob"},
		{"/abs/keys/id_rsa", zeroDir, zeroDir, "/abs/keys/id_rsa"},
		{`C:\keys\id_ed25519`, zeroDir, zeroDir, "C:/keys/id_ed25519"},
	}
	for _, tc := range okCases {
		got, err := apply.ResolvePathUnderBase(tc.raw, tc.base, tc.home)
		if err != nil || got != tc.want {
			t.Fatalf("ResolvePathUnderBase(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	relBase := mustLocalDir(t, "relative/dir")
	badResolve := []struct {
		name string
		raw  string
		base pathalg.LocalDir
		home pathalg.LocalDir
	}{
		{"empty", "   ", posixBase, posixHome},
		{"unc_path", `\\server\share\xops.yaml`, posixBase, posixHome},
		{"double_slash_unc", "//server/share/xops.yaml", posixBase, posixHome},
		{"leading_backslash", `\rootrel\xops.yaml`, posixBase, posixHome},
		{"drive_relative", "C:xops.yaml", posixBase, posixHome},
		{"posix_abs_backslash", `/etc\xops/config.yaml`, posixBase, posixHome},
		{"relative_base_rejected", "./xops.yaml", relBase, posixHome},
		{"missing_home_for_tilde", "~/keys/id_ed25519", posixBase, zeroDir},
		{"nul_control_char", "bad\x00/../good.yaml", posixBase, posixHome},
	}
	for _, tc := range badResolve {
		t.Run("reject_resolve_"+tc.name, func(t *testing.T) {
			if got, err := apply.ResolvePathUnderBase(tc.raw, tc.base, tc.home); err == nil {
				t.Fatalf("ResolvePathUnderBase(%q) 应拒绝非法/不可锚定路径，却返回 %q", tc.raw, got)
			}
		})
	}

	for _, dirOnly := range []string{".", "..", "./", "../", "sub/", `sub\`, "sub/.", "sub/..", "~", "~/", "/", "C:/", `C:\`} {
		if d, f, err := apply.SplitScopedFilePath(dirOnly, posixBase, posixHome); err == nil {
			t.Fatalf("SplitScopedFilePath(%q) 应拒绝目录/无文件名路径，却返回 (%q, %q)", dirOnly, d.String(), f.String())
		}
	}
}

func TestApply_RelativeDotAndBackslashLegacyPathsAnchoredToSourceDir(t *testing.T) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "legacy-off-cwd")
	targetDir := filepath.Join(base, "v2-out")

	buildLegacyKeyFileVault(t,
		filepath.Join(sourceDir, "sub", "credentials"),
		filepath.Join(sourceDir, "sub", "credentials.key"),
		"offline",
		[]legacyOfflineItemSpec{{id: "pw1", value: "anchored-secret"}},
	)
	const legacyYAML = `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline:
      type: encrypted-file
      path: ./sub/credentials
      unlock: key-file
      key_file: ./sub/credentials.key
hosts: { h1: { address: 10.9.0.1 } }
identities: { id1: { user: ops, auth_type: password, login_password_ref: { store_id: offline, item_id: pw1 } } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "./vault",
		TargetVaultKeyPath:    "./vault.key",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:         plan,
		LegacyConfig: legacyCfg,
		SourceDir:    mustLocalDir(t, sourceDir),
		TargetDir:    mustLocalDir(t, targetDir),
		ScopedFS:     osfs.NewScopedRootFS(),
		Entropy:      &detEntropy{seed: 0x71},
		Clock:        fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
	})
	if err != nil || !res.DryLoadPassed || res.MigratedSecrets != 1 || res.DryLoadSecretsChecked != 1 {
		t.Fatalf("含 ./ 相对路径的离线库应锚定至 SourceDir/TargetDir 迁移成功: err=%v res=%+v", err, res)
	}
}
