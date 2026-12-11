package pathwire

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func IsAbsoluteLocalPath(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" {
		return false
	}
	if p[0] == '/' || p[0] == '\\' {
		return true
	}
	return pathalg.HasWindowsDrivePrefix(p)
}

func CleanLexicalPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, `\`, "/")
	prefix, rest, isAbs := splitLexicalPathRoot(norm)
	folded := foldLexicalSegments(rest, isAbs)
	return joinLexicalRootAndSegments(prefix, folded, isAbs)
}

func NormalizeRelativeToBase(raw, baseDir string) string {
	p := strings.TrimSpace(raw)
	if p == "" || strings.HasPrefix(p, "~") || IsAbsoluteLocalPath(p) {
		return p
	}
	base := strings.TrimSpace(baseDir)
	if base == "" {
		return CleanLexicalPath(p)
	}
	return CleanLexicalPath(strings.TrimRight(base, `/\`) + "/" + p)
}

func IsPathLexicallyWithinRoot(targetPath, rootDir string) bool {
	ct := CleanLexicalPath(targetPath)
	cr := CleanLexicalPath(rootDir)
	if ct == "" || cr == "" {
		return false
	}
	tPrefix, _, tAbs := splitLexicalPathRoot(ct)
	rPrefix, _, rAbs := splitLexicalPathRoot(cr)
	if tAbs != rAbs || tPrefix != rPrefix {
		return false
	}
	if cr == "." {
		return ct == "." || (ct != ".." && !strings.HasPrefix(ct, "../"))
	}
	if strings.HasSuffix(cr, "/") {
		return strings.HasPrefix(ct, cr)
	}
	return ct == cr || strings.HasPrefix(ct, cr+"/")
}

func splitLexicalPathRoot(norm string) (prefix, rest string, isAbs bool) {
	if strings.HasPrefix(norm, "//") {
		return "//", strings.TrimLeft(norm, "/"), true
	}
	if strings.HasPrefix(norm, "/") {
		return "/", strings.TrimLeft(norm, "/"), true
	}
	if pathalg.HasWindowsDrivePrefix(norm) {
		drive := strings.ToUpper(norm[:1]) + ":"
		tail := norm[2:]
		if strings.HasPrefix(tail, "/") {
			return drive + "/", strings.TrimLeft(tail, "/"), true
		}
		return drive, tail, false
	}
	if norm == "~" {
		return "~", "", true
	}
	if strings.HasPrefix(norm, "~/") {
		return "~/", strings.TrimLeft(norm[2:], "/"), true
	}
	return "", norm, false
}

func foldLexicalSegments(rest string, isAbs bool) []string {
	if rest == "" {
		return nil
	}
	var stack []string
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) > 0 && stack[len(stack)-1] != ".." {
				stack = stack[:len(stack)-1]
			} else if !isAbs {
				stack = append(stack, "..")
			}
			continue
		}
		stack = append(stack, seg)
	}
	return stack
}

func joinLexicalRootAndSegments(prefix string, segs []string, isAbs bool) string {
	joined := strings.Join(segs, "/")
	if prefix == "~" || prefix == "~/" {
		if joined == "" {
			return "~"
		}
		return "~/" + joined
	}
	if isAbs {
		return prefix + joined
	}
	if joined == "" {
		if prefix != "" {
			return prefix + "."
		}
		return "."
	}
	return prefix + joined
}
