package security

import "github.com/wentf9/xops-cli/core/domain/security/internal/secutil"

// ValidateGlob 校验操作系统无关的护栏 UTF-8 通配符模式语法，
// 拒绝空串、非法 UTF-8、控制字符、Unicode Cf（含 Bidi 双向控制与零宽字符）以及畸形字符类。
func ValidateGlob(pattern string) error {
	return secutil.ValidateGlob(pattern, ErrInvalidGlob)
}

// MatchGlob 使用操作系统无关的 O(|P|*|S|) UTF-8 码点引擎执行通配符匹配（INV-E3）：
// '*' 跨 '/'、'\' 与换行匹配任意序列，'?' 匹配单码点，'[...]' 支持取反与范围，'\' 恒为字面字符。
func MatchGlob(pattern, target string) (bool, error) {
	return secutil.MatchGlob(pattern, target, ErrInvalidGlob)
}

// SanitizePromptText 将 C0/DEL/C1 控制字符、Unicode 行/段分隔符（U+2028/U+2029）、
// Unicode Cf 格式字符（含 Bidi 覆写/隔离与零宽字符）转义为可打印 ASCII 序列，
// 并将非法 UTF-8 原始字节显式转义为 \xHH，抵御审批提示伪造与 Trojan-Source 视觉欺骗。
func SanitizePromptText(raw string) string {
	return secutil.SanitizePromptText(raw)
}

// IsValidNodeID 统一校验跨 NodeOverrides、OperationBinding 与 ScopeSnapshot 的节点标识符：
// 允许长度 1..128 字节的有效可打印非空白 UTF-8，严格拒绝空白、控制字符与 Unicode Cf 格式/Bidi 字符。
func IsValidNodeID(raw string) bool {
	return secutil.IsValidNodeID(raw)
}
