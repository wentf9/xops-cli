package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTUI_StaticZeroVarLogEnumeration(t *testing.T) {
	tuiDir := filepath.Join("..", "..", "internal", "entry", "tui")
	forbidden := []string{"/var/log/*", "*.log", "ListRemoteDir", "filepath.Glob", "os.ReadDir"}
	checked := 0
	err := filepath.WalkDir(tuiDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		checked++
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		content := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(content, tok) {
				t.Errorf("TUI 生产源码 %s 禁止出现 %q（严禁 /var/log/*.log 自动枚举）", p, tok)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("遍历 %s 失败: %v", tuiDir, err)
	}
	if checked == 0 {
		t.Fatalf("未扫描到任何 TUI 生产源码文件: %s", tuiDir)
	}
}
