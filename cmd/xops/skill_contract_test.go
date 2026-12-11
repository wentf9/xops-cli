package main_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
)

func TestShippedSkillsMatchCLISpecAndMCPTools(t *testing.T) {
	skillsRoot := filepath.Join("..", "..", "skills")
	if _, err := os.Stat(skillsRoot); os.IsNotExist(err) {
		return
	}
	rootSpec := clispec.Root()
	validMCP := []string{"nodes", "terminal_exec", "terminal_session", "file", "transfer", "tunnel", "gui"}

	err := filepath.WalkDir(skillsRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".md") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		verifySkillMarkdownContracts(t, path, string(data), rootSpec, validMCP)
		return nil
	})
	if err != nil {
		t.Fatalf("遍历 skills 目录失败: %v", err)
	}
}

func verifySkillMarkdownContracts(t *testing.T, path, content string, rootSpec cliflag.CommandSpec, validMCP []string) {
	t.Helper()
	inFence := false
	isShell := false
	for lineIdx, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			if !inFence {
				inFence = true
				lang := strings.TrimSpace(strings.TrimPrefix(line, "```"))
				isShell = lang == "bash" || lang == "sh" || lang == "shell"
			} else {
				inFence = false
				isShell = false
			}
			continue
		}
		if inFence && isShell {
			checkSkillShellLine(t, path, lineIdx+1, line, rootSpec)
		}
		if !inFence && strings.HasPrefix(line, "|") && strings.Contains(line, "references/") {
			checkSkillMCPTableRow(t, path, lineIdx+1, line, validMCP)
		}
	}
}

func checkSkillShellLine(t *testing.T, path string, lineNo int, line string, rootSpec cliflag.CommandSpec) {
	t.Helper()
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	for seg := range strings.SplitSeq(line, "|") {
		fields := strings.Fields(strings.TrimSpace(seg))
		if len(fields) < 2 || fields[0] != "xops" {
			continue
		}
		sub := firstNonFlagToken(fields[1:])
		if sub == "" || strings.HasPrefix(sub, "<") {
			continue
		}
		if _, ok := cliflag.FindSubcommand(rootSpec, sub); !ok {
			t.Errorf("%s:%d 引用了未在 clispec.Root() 注册的命令 %q: %s", path, lineNo, sub, line)
		}
	}
}

func firstNonFlagToken(tokens []string) string {
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--" {
			return ""
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && (tok == "--lang" || tok == "--policy") && i+1 < len(tokens) {
				i++
			}
			continue
		}
		return tok
	}
	return ""
}

func TestSkillMarkdownContractParserSelfCheck(t *testing.T) {
	rootSpec := clispec.Root()
	validMCP := []string{"nodes", "terminal_exec", "terminal_session", "file", "transfer", "tunnel", "gui"}
	good := "```bash\nxops --lang en exec --json web-01 -- uname -a\ncat in.yaml | xops playbook run --stdin\n```\n| Ops | `exec` | `terminal_exec`, `nodes` | [Ref](references/exec.md) |\n"
	verifySkillMarkdownContracts(t, "synthetic_good.md", good, rootSpec, validMCP)
	if sub := firstNonFlagToken([]string{"--policy", "strict_agent", "--json", "hosts", "list"}); sub != "hosts" {
		t.Fatalf("firstNonFlagToken = %q, want %q", sub, "hosts")
	}
	if _, ok := cliflag.FindSubcommand(rootSpec, "nonexistent-subcmd-xyz"); ok {
		t.Fatal("nonexistent-subcmd-xyz must not match clispec.Root()")
	}
}

func checkSkillMCPTableRow(t *testing.T, path string, lineNo int, line string, validMCP []string) {
	t.Helper()
	cols := strings.Split(line, "|")
	if len(cols) < 5 {
		return
	}
	mcpCell := cols[3]
	for part := range strings.SplitSeq(mcpCell, "`") {
		name := strings.TrimSpace(part)
		if name == "" || strings.ContainsAny(name, " ,/") {
			continue
		}
		if !slices.Contains(validMCP, name) {
			t.Errorf("%s:%d 引用了未知 MCP 工具 %q", path, lineNo, name)
		}
	}
}
