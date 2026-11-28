package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time                             { return c.now }
func (c fixedClock) Since(t time.Time) time.Duration            { return c.now.Sub(t) }
func (c fixedClock) NewTimer(time.Duration) ports.Timer         { return nil }
func (c fixedClock) Sleep(context.Context, time.Duration) error { return nil }

type fileEntrySnap struct {
	rel     string
	size    int64
	modTime int64
	content []byte
}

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

// copyDirTree 递归拷贝只读 testdata 目录至隔离临时目录，确保测试可独立调整密钥文件权限（0600）且零污染仓库夹具。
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

func staticPassphraseProvider(pass string) apply.PassphraseProvider {
	return func(_ context.Context, _ string, use apply.PassphraseUseFunc) error {
		return secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error {
			return use(box)
		})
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

// buildRealXopsBinary 在临时目录编译真实 cmd/xops 二进制，供 E2E 测试实机执行 xops doctor 与 xops playbook validate。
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

// decodeV2PlaybookStrict 复刻 v2 cmdops.DecodePlaybookDocument（YAML->JSON/v2->playbook.Playbook），
// 验证转换产出的 v2 Playbook YAML 100% 满足核心领域不变量。
func decodeV2PlaybookStrict(t *testing.T, raw []byte) playbook.Playbook {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal 失败: %v", err)
	}
	val := yamlNodeToAny(t, &doc)
	jsonBytes, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("jsonv2.Marshal 失败: %v", err)
	}
	var pb playbook.Playbook
	if err := jsonv2.Unmarshal(jsonBytes, &pb); err != nil {
		t.Fatalf("playbook.Playbook 解码失败: %v\njson=%s", err, string(jsonBytes))
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 {
		t.Fatalf("v2 Playbook 无效或版本错误: valid=%v version=%d", pb.IsValid(), pb.Version())
	}
	return pb
}

func yamlNodeToAny(t *testing.T, n *yaml.Node) any {
	t.Helper()
	switch n.Kind {
	case yaml.DocumentNode:
		return yamlNodeToAny(t, n.Content[0])
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			m[n.Content[i].Value] = yamlNodeToAny(t, n.Content[i+1])
		}
		return m
	case yaml.SequenceNode:
		s := make([]any, 0, len(n.Content))
		for _, elem := range n.Content {
			s = append(s, yamlNodeToAny(t, elem))
		}
		return s
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			t.Fatalf("scalar Decode: %v", err)
		}
		return v
	default:
		t.Fatalf("非预期 YAML 节点类型: %v", n.Kind)
		return nil
	}
}

func hasFindingCategory(findings []wizard.FindingJSON, sev, cat string) bool {
	return slices.ContainsFunc(findings, func(f wizard.FindingJSON) bool {
		return f.Severity.String() == sev && f.Category.String() == cat
	})
}
