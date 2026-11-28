package secret

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// MaxBearerTokenBytes 定义 HTTP Bearer 令牌的合法最大字节长度（单源与 mcpruntime HTTP 鉴权对齐）。
const MaxBearerTokenBytes = 4096

// ErrEmptyBearerToken 表示 Bearer 令牌内容为空（含仅包含单个行尾换行符的 token_file）。
var ErrEmptyBearerToken = domi18n.Sentinel(domi18n.KeySecretEmptyBearerToken)

// ErrInvalidBearerToken 表示 Bearer 令牌超长、包含非法 UTF-8、空白或控制字符。
var ErrInvalidBearerToken = domi18n.Sentinel(domi18n.KeySecretInvalidBearerToken)

// IsValidBearerToken 校验原始字节是否满足可见、无空白、无控制字符的合法 UTF-8 Bearer 令牌语法
// （非空、长度 <= MaxBearerTokenBytes、合法 UTF-8 且不含 <=0x20 或 0x7f 字节）。
func IsValidBearerToken(raw []byte) bool {
	if len(raw) == 0 || len(raw) > MaxBearerTokenBytes || !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b <= 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// Verifier 是并发安全（生命周期内只读、零 sync/atomic）、零明文驻留的常量时间机密核验器（ADR-018）。
//
// 核心不变量：
//   - 构造期在 SecretBox.Use 保护作用域内使用每进程 32 字节随机密钥计算 HMAC-SHA256 摘要，
//     仅保存不可变 key 与 expectedMAC，彻底消除常驻明文与长度侧信道；
//   - 不含 SecretBox 字段，自然通过 xopsvet/secretbox 受限容器与类型边界审计，
//     可供非明文消费白名单包（如 cmd/xops、core/internal/mcpruntime）安全持有与核验；
//   - 全字段私有且零值失败关闭（//xops:opaque + //xops:failclosed）：零值、nil 及 Wipe 后
//     VerifyBytes / VerifyBox 恒返回 false；
//   - 故意不实现任何 Text/JSON/Binary 序列化接口，触发 Go 1.27 encoding/json/v2 原生返回 *SemanticError；
//   - 生命周期内只读可安全多协程并发调用 VerifyBytes / VerifyBox；Wipe 仅允许在所有调用方排空停机后调用。
//
//xops:opaque
//xops:failclosed
type Verifier struct {
	key         [sha256.Size]byte
	expectedMAC [sha256.Size]byte
	valid       bool
}

// NewVerifier 使用显式注入的非全零 32 字节密钥对借用的 SecretBox 计算 HMAC-SHA256 标签并构造 Verifier。
// 拒绝全零 key、nil 或无效/已销毁的 box；本函数不在内存留存原始明文且不要求调用方位于明文消费白名单。
func NewVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	if key == ([sha256.Size]byte{}) {
		return nil, domi18n.EF(ErrSecretInvalid, domi18n.KeyCommonZeroEntropy)
	}
	if box == nil {
		return nil, ErrSecretInvalid
	}
	var expected [sha256.Size]byte
	err := box.Use(func(plain []byte) error {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(plain)
		mac.Sum(expected[:0])
		return nil
	})
	if err != nil {
		clear(expected[:])
		return nil, err
	}
	return &Verifier{key: key, expectedMAC: expected, valid: true}, nil
}

// NewBearerTokenVerifier 严格原样校验借用 SecretBox 中的精确 Bearer 令牌（不剥离换行符）并构造 *Verifier；
// 适用于 token_env 或已精确提取的令牌，空令牌返回包装 ErrSecretInvalid 与 ErrEmptyBearerToken 的错误，
// 语法非法或超长返回包装 ErrSecretInvalid 与 ErrInvalidBearerToken 的错误（零明文驻留、零白名单扩张）。
func NewBearerTokenVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	return newBearerVerifierFromBox(key, box, false)
}

// NewBearerTokenFileVerifier 在 SecretBox.Use 作用域内剥离至多一个末尾 "\r\n" 或 "\n" 后，
// 严格校验非空与 IsValidBearerToken 并单次计算 HMAC-SHA256 构造 *Verifier（专供 token_file 使用）；
// 绝不吞并双换行或首尾空白，失败时返回包装 ErrSecretInvalid 与 ErrEmptyBearerToken / ErrInvalidBearerToken 的静态结构化错误。
func NewBearerTokenFileVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	return newBearerVerifierFromBox(key, box, true)
}

func newBearerVerifierFromBox(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
	stripSingleEOL bool,
) (*Verifier, error) {
	if key == ([sha256.Size]byte{}) {
		return nil, domi18n.EF(ErrSecretInvalid, domi18n.KeyCommonZeroEntropy)
	}
	if box == nil {
		return nil, ErrSecretInvalid
	}
	var expected [sha256.Size]byte
	err := box.Use(func(plain []byte) error {
		tok := plain
		if stripSingleEOL {
			tok = tok[:len(tok)-trailingSingleEOLLen(tok)]
		}
		if len(tok) == 0 {
			return ErrEmptyBearerToken
		}
		if !IsValidBearerToken(tok) {
			return ErrInvalidBearerToken
		}
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(tok)
		mac.Sum(expected[:0])
		return nil
	})
	if err != nil {
		clear(expected[:])
		return nil, wrapBearerVerifierError(err)
	}
	return &Verifier{key: key, expectedMAC: expected, valid: true}, nil
}

func trailingSingleEOLLen(raw []byte) int {
	if bytes.HasSuffix(raw, []byte("\r\n")) {
		return 2
	}
	if bytes.HasSuffix(raw, []byte("\n")) {
		return 1
	}
	return 0
}

func wrapBearerVerifierError(err error) error {
	if errors.Is(err, ErrEmptyBearerToken) || errors.Is(err, ErrInvalidBearerToken) {
		return domi18n.WrapSentinel(ErrSecretInvalid, err)
	}
	return err
}

// VerifyBytes 以 HMAC-SHA256 与常量时间比对核验候选用字节切片 candidate 是否与目标机密一致。
// 零值、nil 或已 Wipe 的 Verifier 严格失败关闭恒返回 false；生命周期内只读且可并发安全调用。
func (v *Verifier) VerifyBytes(candidate []byte) bool {
	if !v.IsValid() {
		return false
	}
	var equal bool
	Do(func() {
		got := computeHMACSHA256(v.key, candidate)
		equal = subtle.ConstantTimeCompare(got[:], v.expectedMAC[:]) == 1
		clear(got[:])
	})
	return equal
}

// VerifyBox 以 HMAC-SHA256 与常量时间比对核验借用的 SecretBox 是否与目标机密一致。
// 零值、nil、已 Wipe 的 Verifier 或无效 box 严格失败关闭恒返回 false；可由非明文白名单包安全调用。
func (v *Verifier) VerifyBox(
	//xops:borrowed
	box *SecretBox,
) bool {
	if !v.IsValid() || !box.IsValid() {
		return false
	}
	var equal bool
	Do(func() {
		got := computeHMACSHA256(v.key, box.raw)
		equal = subtle.ConstantTimeCompare(got[:], v.expectedMAC[:]) == 1
		clear(got[:])
	})
	return equal
}

// Wipe 清零内部 HMAC 密钥与期望标签并将 Verifier 标记为永久失效；对 nil 接收者无操作且可幂等重复调用。
// 仅允许在全部并发核验协程排空停机后的资源释放阶段调用。
func (v *Verifier) Wipe() {
	if v == nil {
		return
	}
	clear(v.key[:])
	clear(v.expectedMAC[:])
	v.valid = false
}

// IsValid 报告 Verifier 是否已通过 NewVerifier 有效初始化且尚未被 Wipe。
func (v *Verifier) IsValid() bool {
	return v != nil && v.valid && v.key != ([sha256.Size]byte{})
}

// IsZero 报告 Verifier 是否为 nil、未初始化零值或已销毁失效态。
func (v *Verifier) IsZero() bool { return !v.IsValid() }

// String 返回恒定脱敏占位符，防止日志或格式化输出泄露内部密钥与 MAC 摘要。
func (v Verifier) String() string { return redactedSecretPlaceholder }

// GoString 返回恒定脱敏占位符，防止 %#v 格式化暴露内部字段。
func (v Verifier) GoString() string { return redactedSecretPlaceholder }

func computeHMACSHA256(key [sha256.Size]byte, data []byte) [sha256.Size]byte {
	var sum [sha256.Size]byte
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(data)
	mac.Sum(sum[:0])
	return sum
}
