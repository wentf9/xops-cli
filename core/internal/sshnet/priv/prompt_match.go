package priv

import (
	"bytes"
	"regexp"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	sudoRSPromptPrefix         = "[sudo: "
	maxSudoRSSuffixBytes       = 64
	maxCustomPromptWindowBytes = 4096 // 自定义 RE2 提权口令提示匹配严格限定在认证头前 4 KiB 有界窗口内
)

// compileCustomPromptPattern 对 ports.PrivilegeRequest.PromptPattern 执行纵深防御校验与 RE2 预编译：
// 仅 su/doas 允许非空 RE2 正则，sudo 携带非空正则一律 fail-closed 报错。
func compileCustomPromptPattern(req ports.PrivilegeRequest) (*regexp.Regexp, error) {
	pat, hasPattern := req.PromptPattern().Get()
	if !hasPattern {
		return nil, nil
	}
	if req.Method() == ports.PrivilegeMethodSudo {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
	}
	if pat == "" {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "prompt_pattern"))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
	}
	return re, nil
}

// matchCustomPrompt 在剩余认证头有界窗口（remainingWindow <= 4 KiB）内执行 RE2 匹配：
//   - 忽略零宽匹配，防止空匹配死循环或无输入误触发送口令；
//   - 窗口内尚未凑满 remainingWindow 且未命中时返回 needMore=true 保留前缀供跨分片匹配；
//   - 一旦 data 长度达到 remainingWindow 仍未命中，返回 needMore=false 封口窗口并恢复安全裁剪，
//     彻底杜绝 4 KiB 之后输出伪造匹配或无界缓冲。
func matchCustomPrompt(re *regexp.Regexp, data []byte, remainingWindow int) (start, end int, found, needMore bool) {
	if re == nil || remainingWindow <= 0 {
		return 0, 0, false, false
	}
	winLen := min(len(data), remainingWindow)
	if s, e, ok := findNonEmptyRegexIndex(re, data[:winLen]); ok {
		return s, e, true, false
	}
	if len(data) < remainingWindow {
		return 0, 0, false, true
	}
	return 0, 0, false, false
}

func findNonEmptyRegexIndex(re *regexp.Regexp, win []byte) (int, int, bool) {
	if len(win) == 0 {
		return 0, 0, false
	}
	if loc := re.FindIndex(win); loc != nil && loc[1] > loc[0] {
		return loc[0], loc[1], true
	}
	for _, loc := range re.FindAllIndex(win, -1) {
		if loc[1] > loc[0] {
			return loc[0], loc[1], true
		}
	}
	return 0, 0, false
}

// sudoPromptFeedback 在识别到 sudo-rs 封套提示后抑制紧随其后的回显掩码字节（* / \b / 空格 / \r），
// 遇换行符或首个非掩码诊断字节即停止吞噬，确保后续诊断信息完整透出。
type sudoPromptFeedback bool

func (f *sudoPromptFeedback) consume(data []byte) []byte {
	for *f && len(data) > 0 {
		switch data[0] {
		case '*', '\b', ' ', '\r':
			data = data[1:]
		case '\n':
			data = data[1:]
			*f = false
		default:
			*f = false
		}
	}
	return data
}

// matchPrivilegePrompt 依据提权协议匹配口令质询帧（sudo 精确随机令牌与 sudo-rs 封套、su/doas password 提示）。
func matchPrivilegePrompt(method ports.PrivilegeMethod, promptToken string, data []byte) (start, end int, found, needMore bool) {
	switch method {
	case ports.PrivilegeMethodSudo:
		return matchSudoPrompt(promptToken, data)
	case ports.PrivilegeMethodSu:
		return matchKeywordPrompt(data, "password:")
	case ports.PrivilegeMethodDoas:
		return matchKeywordPrompt(data, "password:")
	default:
		return 0, 0, false, false
	}
}

func matchSudoPrompt(marker string, data []byte) (start, end int, found, needMore bool) {
	idx := bytes.Index(data, []byte(marker))
	if idx < 0 {
		return 0, 0, false, hasPartialTail(data, marker) || hasPartialTail(data, sudoRSPromptPrefix)
	}
	mStart, mEnd := idx, idx+len(marker)
	if !bytes.HasSuffix(data[:mStart], []byte(sudoRSPromptPrefix)) {
		return mStart, mEnd, true, false
	}
	return expandSudoRSEnvelope(data, mStart, mEnd)
}

func expandSudoRSEnvelope(data []byte, start, end int) (int, int, bool, bool) {
	suffix := data[end:]
	if len(suffix) == 0 || (len(suffix) == 1 && suffix[0] == ']') {
		return 0, 0, false, true
	}
	if suffix[0] != ']' || suffix[1] != ' ' {
		return start, end, true, false
	}
	win := suffix[:min(len(suffix), maxSudoRSSuffixBytes)]
	if colonEnd, ok := findPromptColonEnd(win); ok {
		return start - len(sudoRSPromptPrefix), end + colonEnd, true, false
	}
	if len(suffix) < maxSudoRSSuffixBytes && !bytes.ContainsAny(suffix, "\r\n") {
		return 0, 0, false, true
	}
	return start, end, true, false
}

func findPromptColonEnd(win []byte) (int, bool) {
	// 按原始 UTF-8 字节序列匹配本地化 sudo-rs 提示尾部的全角冒号（U+FF1A），避免生产源码出现全角字符字面量。
	fwColon := []byte{0xef, 0xbc, 0x9a}
	for i := 0; i < len(win); i++ {
		if win[i] == '\r' || win[i] == '\n' {
			return 0, false
		}
		if win[i] == ':' {
			return i + 1, true
		}
		if bytes.HasPrefix(win[i:], fwColon) {
			return i + len(fwColon), true
		}
	}
	return 0, false
}

func matchKeywordPrompt(data []byte, keyword string) (start, end int, found, needMore bool) {
	lower := bytes.ToLower(data)
	kw := []byte(keyword)
	if idx := bytes.Index(lower, kw); idx >= 0 {
		endIdx := idx + len(kw)
		if endIdx < len(data) && data[endIdx] == ' ' {
			endIdx++
		}
		return idx, endIdx, true, false
	}
	return 0, 0, false, hasPartialTail(lower, keyword)
}

func hasPartialTail(data []byte, prefix string) bool {
	limit := min(len(prefix)-1, len(data))
	for size := 1; size <= limit; size++ {
		if bytes.HasSuffix(data, []byte(prefix[:size])) {
			return true
		}
	}
	return false
}

// isPermissionPolicyDeniedDiagnostic 识别远端提权因策略/权限硬拒绝（非口令错误）中止的诊断特征。
// "operation not permitted"（POSIX EPERM）仅在 doas 协议下视为策略拒绝，避免 su/sudo
// 登录壳初始化阶段的 ulimit/mesg 告警误把口令错误归类为权限拒绝从而阻断按需重弹窗。
func isPermissionPolicyDeniedDiagnostic(method ports.PrivilegeMethod, diag string) bool {
	lower := strings.ToLower(diag)
	for _, needle := range [...]string{
		"not in the sudoers",
		"is not allowed to execute",
		"may not run sudo",
		"not allowed to run",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if method == ports.PrivilegeMethodDoas {
		return strings.Contains(lower, "doas: operation not permitted") ||
			(strings.Contains(lower, "operation not permitted") && !isPasswordRejectedDiagnostic(diag))
	}
	return false
}

// isRequireTTYDiagnostic 识别远端 sudo/su 在无 TTY 环境下因 Defaults requiretty 或缺少终端拒绝提权的诊断特征。
func isRequireTTYDiagnostic(diag string) bool {
	lower := strings.ToLower(diag)
	for _, needle := range [...]string{
		"a tty is required",
		"a terminal is required",
		"must be run from a terminal",
		"no tty present",
		"sorry, you must have a tty",
		"you must have a tty to run sudo",
		"requiretty",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// isPasswordRequiredDiagnostic 识别远端提权在未提交口令时明确要求输入口令的诊断特征。
func isPasswordRequiredDiagnostic(diag string) bool {
	lower := strings.ToLower(diag)
	for _, needle := range [...]string{
		"a password is required",
		"password is required",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// isPasswordRejectedDiagnostic 识别远端提权明确因口令校验失败中止的诊断特征（排除策略/权限、缺 TTY 与纯缺密提示）。
func isPasswordRejectedDiagnostic(diag string) bool {
	lower := strings.ToLower(diag)
	for _, needle := range [...]string{
		"sorry, try again",
		"incorrect password",
		"authentication failure",
		"authentication failed",
		"incorrect passphrase",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// classifyPreReadyDiagnostic 在就绪帧前对非口令硬拒绝诊断进行严格分类：
// 策略/权限拒绝映射为 ErrPermissionDenied，缺 TTY 环境拒绝映射为 ErrUnsupported（SFTP 模式保留专用提示），
// 均严格优先于口令拒绝与缺密判定，避免上游按口令错误触发无效重弹窗。
func classifyPreReadyDiagnostic(method ports.PrivilegeMethod, diag string, isSFTP bool) error {
	if isPermissionPolicyDeniedDiagnostic(method, diag) {
		return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
	}
	if isRequireTTYDiagnostic(diag) {
		if isSFTP {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
		}
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivTTYRequired)
	}
	return nil
}

// classifyPreReadyAuthEnded 在排除策略/缺 TTY 硬拒绝后对未就绪早退执行口令错误分类：
// 已提交口令、显式 NonInteractive 或命中口令校验失败特征归类为 KeyPrivAuthRejected；
// 未提交口令且允许交互时命中“需要口令”诊断归类为 KeyPrivPasswordRequired，以便上游触发按需提示；
// 其余未知早退返回 nil，由调用方按路径保留原始哨兵。
func classifyPreReadyAuthEnded(diag string, sentAttempts int, nonInteractive bool) error {
	if sentAttempts > 0 || nonInteractive || isPasswordRejectedDiagnostic(diag) {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if isPasswordRequiredDiagnostic(diag) {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	return nil
}
