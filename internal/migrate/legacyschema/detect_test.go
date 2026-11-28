package legacyschema_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

func TestDetectLegacySchemaV1_MissingAndCleanDirs(t *testing.T) {
	ctx := context.Background()
	fs := osfs.NewScopedRootFS()

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	detected, artifact, err := legacyschema.DetectLegacySchemaV1(ctx, fs, mustLocalDir(t, missing))
	if err != nil || detected || artifact != "" {
		t.Fatalf("缺失目录期望 (false, \"\", nil), 实际 (%v, %q, %v)", detected, artifact, err)
	}

	tmp := t.TempDir()
	mustWriteFile(t, filepath.Join(tmp, legacyschema.LegacyConfigFileName), "schema_version: 2\n")
	before := listDirNames(t, tmp)
	detected, artifact, err = legacyschema.DetectLegacySchemaV1(ctx, fs, mustLocalDir(t, tmp))
	if err != nil || detected || artifact != "" {
		t.Fatalf("干净 v2 目录期望 (false, \"\", nil), 实际 (%v, %q, %v)", detected, artifact, err)
	}
	if after := listDirNames(t, tmp); !slices.Equal(before, after) {
		t.Fatalf("只读探测不得产生旁路锁或文件变更: before=%v after=%v", before, after)
	}
}

func TestDetectLegacySchemaV1_DetectsArtifactsDeterministically(t *testing.T) {
	ctx := context.Background()
	fs := osfs.NewScopedRootFS()

	cases := []struct {
		name  string
		files []string
		want  string
	}{
		{"secret_key", []string{legacyschema.LegacySchemaV1KeyFile}, legacyschema.LegacySchemaV1KeyFile},
		{"passwords_json", []string{legacyschema.LegacySchemaV1PasswordsFile}, legacyschema.LegacySchemaV1PasswordsFile},
		{"both_prefers_secret_key", []string{legacyschema.LegacySchemaV1KeyFile, legacyschema.LegacySchemaV1PasswordsFile}, legacyschema.LegacySchemaV1KeyFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, f := range tc.files {
				mustWriteFile(t, filepath.Join(tmp, f), "dummy")
			}
			detected, artifact, err := legacyschema.DetectLegacySchemaV1(ctx, fs, mustLocalDir(t, tmp))
			if err != nil || !detected || artifact != tc.want {
				t.Fatalf("期望 (true, %q, nil), 实际 (%v, %q, %v)", tc.want, detected, artifact, err)
			}
		})
	}
}

func TestDetectLegacySchemaV1_NonRegularAndSymlinkFailClosed(t *testing.T) {
	ctx := context.Background()
	fs := osfs.NewScopedRootFS()

	dirCase := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirCase, legacyschema.LegacySchemaV1KeyFile), 0o700); err != nil {
		t.Fatalf("创建同名目录失败: %v", err)
	}
	if detected, artifact, err := legacyschema.DetectLegacySchemaV1(ctx, fs, mustLocalDir(t, dirCase)); detected || artifact != "" || !errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported) {
		t.Fatalf("同名目录应 fail-closed 返回 ErrLegacySchemaV1Unsupported, 实际 (%v, %q, %v)", detected, artifact, err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	linkCase := t.TempDir()
	target := filepath.Join(linkCase, "real.txt")
	mustWriteFile(t, target, "x")
	if err := os.Symlink(target, filepath.Join(linkCase, legacyschema.LegacySchemaV1PasswordsFile)); err != nil {
		t.Fatalf("创建软链失败: %v", err)
	}
	if detected, artifact, err := legacyschema.DetectLegacySchemaV1(ctx, fs, mustLocalDir(t, linkCase)); detected || artifact != "" || !errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported) {
		t.Fatalf("符号链接应 fail-closed 返回 ErrLegacySchemaV1Unsupported, 实际 (%v, %q, %v)", detected, artifact, err)
	}
}

func TestDetectLegacySchemaV1_InvalidArgumentsFailClosed(t *testing.T) {
	ctx := context.Background()
	fs := osfs.NewScopedRootFS()
	dir := mustLocalDir(t, t.TempDir())

	var nilCtx context.Context
	if _, _, err := legacyschema.DetectLegacySchemaV1(nilCtx, fs, dir); !errors.Is(err, legacyschema.ErrInvalidLegacyConfig) {
		t.Fatalf("nil ctx 应失败关闭: %v", err)
	}
	if _, _, err := legacyschema.DetectLegacySchemaV1(ctx, nil, dir); !errors.Is(err, legacyschema.ErrInvalidLegacyConfig) {
		t.Fatalf("nil ScopedRootFS 应失败关闭: %v", err)
	}
	var invalidDir pathalg.LocalDir
	if _, _, err := legacyschema.DetectLegacySchemaV1(ctx, fs, invalidDir); !errors.Is(err, legacyschema.ErrInvalidLegacyConfig) {
		t.Fatalf("零值 LocalDir 应失败关闭: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := legacyschema.DetectLegacySchemaV1(canceledCtx, fs, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 应返回 context.Canceled: %v", err)
	}
}

func mustLocalDir(t *testing.T, p string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(p)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q) 失败: %v", p, err)
	}
	return d
}

func mustWriteFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("写入 %q 失败: %v", p, err)
	}
}

func listDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir 失败: %v", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}
