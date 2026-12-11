package engine_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
)

var (
	_ *option.RequestTTYMode  = (*engine.RequestTTYMode)(nil)
	_ *engine.RequestTTYMode  = (*option.RequestTTYMode)(nil)
	_ *security.PolicyProfile = (*engine.PolicyProfile)(nil)
	_ *engine.PolicyProfile   = (*security.PolicyProfile)(nil)
)

func TestCoreSeamTypeAliasesAndASTInvariants(t *testing.T) {
	if engine.RequestTTYForce != option.RequestTTYForce || engine.PolicyProfileStrictAgent != security.PolicyProfileStrictAgent {
		t.Fatal("engine 与 domain 权威枚举常量失配")
	}
	coreRoot := mustResolveCoreRoot(t)
	var winViolations, escViolations []string
	err := filepath.WalkDir(coreRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !isCoreProdGoFile(path) {
			return nil
		}
		rel, rErr := filepath.Rel(coreRoot, path)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasPrefix(relSlash, "ports/tck/") {
			return nil
		}
		return scanCoreProdFileForSeamInvariants(path, relSlash, &winViolations, &escViolations)
	})
	if err != nil {
		t.Fatalf("WalkDir(core): %v", err)
	}
	if len(winViolations) > 0 {
		t.Fatalf("Win32 NT 前缀字面量必须收口于 core/domain/pathalg/**，发现违规：\n%s", strings.Join(winViolations, "\n"))
	}
	if len(escViolations) > 0 {
		t.Fatalf("终端转义序列解析字面量不得在 core/internal/** 复现（须复用 security.StripTerminalEscapes），发现违规：\n%s", strings.Join(escViolations, "\n"))
	}
}

func mustResolveCoreRoot(t *testing.T) string {
	t.Helper()
	coreRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("filepath.Abs(..): %v", err)
	}
	if _, err := os.Stat(filepath.Join(coreRoot, "go.mod")); err != nil {
		t.Fatalf("未在 %s 找到 core/go.mod: %v", coreRoot, err)
	}
	return coreRoot
}

func isCoreProdGoFile(path string) bool {
	return strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
}

func scanCoreProdFileForSeamInvariants(absPath, relSlash string, winOut, escOut *[]string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, nil, 0)
	if err != nil {
		return err
	}
	allowWinPrefix := strings.HasPrefix(relSlash, "domain/pathalg/")
	checkEscape := strings.HasPrefix(relSlash, "internal/")
	var lits []*ast.BasicLit
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok {
			lits = append(lits, lit)
		}
		return true
	})
	for _, lit := range lits {
		if err := checkCoreProdBasicLit(fset, relSlash, lit, allowWinPrefix, checkEscape, winOut, escOut); err != nil {
			return err
		}
	}
	return nil
}

func checkCoreProdBasicLit(
	fset *token.FileSet,
	relSlash string,
	lit *ast.BasicLit,
	allowWinPrefix, checkEscape bool,
	winOut, escOut *[]string,
) error {
	pos := fset.Position(lit.Pos())
	if !allowWinPrefix && lit.Kind == token.STRING {
		hit, err := hasForbiddenWinNTPrefixLit(lit.Value)
		if err != nil {
			return err
		}
		if hit {
			*winOut = append(*winOut, relSlash+":"+strconv.Itoa(pos.Line)+": "+lit.Value)
		}
	}
	if checkEscape {
		hit, err := hasForbiddenTermEscapeLit(lit)
		if err != nil {
			return err
		}
		if hit {
			*escOut = append(*escOut, relSlash+":"+strconv.Itoa(pos.Line)+": "+lit.Value)
		}
	}
	return nil
}

func hasForbiddenWinNTPrefixLit(rawLit string) (bool, error) {
	val, err := strconv.Unquote(rawLit)
	if err != nil {
		return false, err
	}
	lower := strings.ToLower(val)
	return strings.Contains(lower, "dosdevices") ||
		strings.Contains(lower, "globalroot") ||
		strings.Contains(lower, "volume{"), nil
}

func hasForbiddenTermEscapeLit(lit *ast.BasicLit) (bool, error) {
	switch lit.Kind {
	case token.INT:
		lower := strings.ToLower(lit.Value)
		return lower == "0x1b" || lower == "0x9b", nil
	case token.CHAR:
		val, err := strconv.Unquote(lit.Value)
		return val == "\x1b" || val == "\u009b", err
	case token.STRING:
		val, err := strconv.Unquote(lit.Value)
		return strings.ContainsRune(val, 0x1b) || strings.ContainsRune(val, 0x9b), err
	default:
		return false, nil
	}
}
