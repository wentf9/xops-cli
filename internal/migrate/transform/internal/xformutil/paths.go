package xformutil

import "strings"

// IsAbsoluteLocalPath 报告原始本地路径是否为 POSIX 绝对路径（/...）、Windows 根/UNC 路径（\...）或带盘符路径（X:...）。
func IsAbsoluteLocalPath(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" {
		return false
	}
	if p[0] == '/' || p[0] == '\\' {
		return true
	}
	return len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':'
}

// IsRelativeLocalPath 报告原始本地路径是否为非空、非波浪号（~）且非绝对路径的相对路径。
func IsRelativeLocalPath(raw string) bool {
	p := strings.TrimSpace(raw)
	return p != "" && !strings.HasPrefix(p, "~") && !IsAbsoluteLocalPath(p)
}

// IsRelativeKeyPath 报告私钥路径是否为可静态锚定至源目录的相对路径：
// 非空、非 "none"（不区分大小写）、不含 '%' OpenSSH 令牌、不以 '~' 开头且非绝对路径。
func IsRelativeKeyPath(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" || strings.EqualFold(p, "none") || strings.ContainsRune(p, '%') {
		return false
	}
	return !strings.HasPrefix(p, "~") && !IsAbsoluteLocalPath(p)
}

// NormalizeRelativeToBase 将相对路径按 baseDir 做跨平台纯词法锚定与段折叠（零文件系统 I/O）；
// 绝对路径与以 '~' 开头的路径原样保留（仅去除首尾空白）。
func NormalizeRelativeToBase(raw, baseDir string) string {
	p := strings.TrimSpace(raw)
	if p == "" || strings.HasPrefix(p, "~") || IsAbsoluteLocalPath(p) {
		return p
	}
	base := strings.TrimSpace(baseDir)
	if base == "" {
		return CleanLexicalPath(p)
	}
	return CleanLexicalPath(strings.TrimRight(base, "/\\") + "/" + p)
}

// CleanLexicalPath 对 POSIX、Windows 盘符、UNC 或波浪号/相对路径执行纯词法 '/' 规范化与 '.'/'..' 段折叠。
func CleanLexicalPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, "\\", "/")
	prefix, rest, isAbs := splitPathRoot(norm)
	folded := foldPathSegments(rest, isAbs)
	return joinRootAndSegments(prefix, folded, isAbs)
}

// IsPathLexicallyWithinRoot 纯词法判断 targetPath 是否与 rootDir 相同或位于其子树内（零文件系统 I/O）；
// 若两者根类型不兼容（例如绝对路径与相对路径、或波浪号与非波浪号路径），保守返回 false。
func IsPathLexicallyWithinRoot(targetPath, rootDir string) bool {
	ct := CleanLexicalPath(targetPath)
	cr := CleanLexicalPath(rootDir)
	if ct == "" || cr == "" {
		return false
	}
	tPrefix, _, tAbs := splitPathRoot(ct)
	rPrefix, _, rAbs := splitPathRoot(cr)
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

func splitPathRoot(norm string) (prefix, rest string, isAbs bool) {
	if strings.HasPrefix(norm, "//") {
		return "//", strings.TrimLeft(norm, "/"), true
	}
	if strings.HasPrefix(norm, "/") {
		return "/", strings.TrimLeft(norm, "/"), true
	}
	if len(norm) >= 2 && isASCIIAlpha(norm[0]) && norm[1] == ':' {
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

func foldPathSegments(rest string, isAbs bool) []string {
	if rest == "" {
		return nil
	}
	var stack []string
	for _, seg := range strings.Split(rest, "/") {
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

func joinRootAndSegments(prefix string, segs []string, isAbs bool) string {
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

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// MCPSandboxViolation 描述纯词法沙箱互斥自检捕获到的敏感文件落入 MCP TransferRoot 违例。
type MCPSandboxViolation struct {
	Kind string
	Path string
	Root string
}

// FindMCPSandboxViolations 纯词法检查所有 v2 离线库 key_file 与 mcp.auth.token_file 是否落入 transferRoot 内。
func FindMCPSandboxViolations(transferRoot, targetDir string, offlineKeyFiles []string, tokenFile string) []MCPSandboxViolation {
	if strings.TrimSpace(transferRoot) == "" {
		return nil
	}
	var out []MCPSandboxViolation
	check := func(kind, rawPath string) {
		if strings.TrimSpace(rawPath) == "" {
			return
		}
		norm := NormalizeRelativeToBase(rawPath, targetDir)
		if IsPathLexicallyWithinRoot(norm, transferRoot) {
			out = append(out, MCPSandboxViolation{Kind: kind, Path: norm, Root: transferRoot})
		}
	}
	for _, kf := range offlineKeyFiles {
		check("vault_key_file", kf)
	}
	check("mcp_token_file", tokenFile)
	return out
}

// StricterRiskThreshold 折叠两条节点护栏审批阈值并返回更严格者（safe > moderate > dangerous），防止多键合并时静默放松策略。
func StricterRiskThreshold(a, b string) string {
	if riskThresholdRank(a) <= riskThresholdRank(b) {
		return a
	}
	return b
}

func riskThresholdRank(v string) int {
	switch v {
	case "safe":
		return 0
	case "moderate":
		return 1
	case "dangerous":
		return 2
	default:
		return 3
	}
}
