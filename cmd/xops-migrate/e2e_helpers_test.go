//go:build e2e

package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

type fileEntrySnap struct {
	rel     string
	size    int64
	modTime int64
	content []byte
}

func snapshotDirTree(t *testing.T, root string) []fileEntrySnap {
	t.Helper()
	var out []fileEntrySnap
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		var content []byte
		if info.Mode().IsRegular() {
			content, err = os.ReadFile(p)
			if err != nil {
				return err
			}
		}
		out = append(out, fileEntrySnap{
			rel:     rel,
			size:    info.Size(),
			modTime: info.ModTime().UnixNano(),
			content: content,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotDirTree(%q): %v", root, err)
	}
	return out
}

func assertSourceTreeUntouched(t *testing.T, root string, before []fileEntrySnap) {
	t.Helper()
	after := snapshotDirTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("旧源目录文件数量发生变化: before=%d after=%d", len(before), len(after))
	}
	for i := range before {
		a, b := before[i], after[i]
		if a.rel != b.rel || a.size != b.size || a.modTime != b.modTime || !bytes.Equal(a.content, b.content) {
			t.Fatalf("旧源目录被修改: before=%s(size=%d,mtime=%d) after=%s(size=%d,mtime=%d)",
				a.rel, a.size, a.modTime, b.rel, b.size, b.modTime)
		}
		if strings.HasSuffix(b.rel, ".lock") {
			t.Fatalf("旧源目录绝不允许出现 .lock 文件: %s", b.rel)
		}
	}
}

func assertVaultSecretEquals(t *testing.T, v ports.SecretVault, storeName, itemName, want string) {
	t.Helper()
	ref, err := secret.NewRef(storeName, itemName)
	if err != nil {
		t.Fatalf("secret.NewRef(%s/%s): %v", storeName, itemName, err)
	}
	matched := false
	err = v.WithSecret(context.Background(), ref, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
			matched = box.Equal(wantBox)
			return nil
		})
	})
	if err != nil || !matched {
		t.Fatalf("目标 v2 凭据 %s/%s 校验失败: err=%v matched=%v", storeName, itemName, err, matched)
	}
}

func buildRealXopsBinary(t *testing.T) string {
	t.Helper()
	binName := "xops-e2e-check"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", binPath, "./cmd/xops")
	cmd.Dir = repoRootDir(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("编译真实 cmd/xops 失败: %v\n%s", err, string(out))
	}
	return binPath
}

func runRealXopsCommand(t *testing.T, binPath, xopsHome string, args ...string) (string, error) {
	t.Helper()
	isolatedHome := t.TempDir()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(),
		"HOME="+isolatedHome,
		"USERPROFILE="+isolatedHome,
		"XOPS_HOME="+xopsHome,
		"XOPS_CONFIG_DIR=",
		"XOPS_LANG=en",
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func hasFindingCategory(findings []wizard.FindingJSON, sev, cat string) bool {
	return slices.ContainsFunc(findings, func(f wizard.FindingJSON) bool {
		return f.Severity.String() == sev && f.Category.String() == cat
	})
}
