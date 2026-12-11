package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/playbookcodec"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time                             { return c.now }
func (c fixedClock) Since(t time.Time) time.Duration            { return c.now.Sub(t) }
func (c fixedClock) NewTimer(time.Duration) ports.Timer         { return nil }
func (c fixedClock) Sleep(context.Context, time.Duration) error { return nil }

func repoRootDir(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("解析仓库根目录失败: %v", err)
	}
	return abs
}

func migrateTestdataDir(t *testing.T, elems ...string) string {
	t.Helper()
	parts := append([]string{repoRootDir(t), "internal", "migrate", "testdata"}, elems...)
	return filepath.Join(parts...)
}

func copyDirTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
	if err != nil {
		t.Fatalf("copyDirTree(%q -> %q): %v", src, dst, err)
	}
}

func staticPassphraseProvider(pass string) apply.PassphraseProvider {
	return func(_ context.Context, _ string, use apply.PassphraseUseFunc) error {
		return secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error {
			return use(box)
		})
	}
}

func decodeV2PlaybookStrict(t *testing.T, raw []byte) playbook.Playbook {
	t.Helper()
	pb, err := playbookcodec.DecodeDocument(raw)
	if err != nil {
		t.Fatalf("playbookcodec.DecodeDocument 失败: %v\nYAML:\n%s", err, string(raw))
	}
	return pb
}

func assertNoDashFileCreated(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, "-")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("严禁在工作目录 %q 创建名为 '-' 的文件: statErr=%v", dir, err)
	}
}
