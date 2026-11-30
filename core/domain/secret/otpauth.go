package secret

import (
	"strconv"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	defaultOTPAuthDigits = 6
	minOTPAuthDigits     = 6
	maxOTPAuthDigits     = 10
	defaultOTPAuthPeriod = 30
	maxOTPAuthPeriod     = 86400
	maxOTPAuthLabelBytes = 256
	maxOTPAuthSeedBytes  = 4096
)

// OTPAuthAlgorithm 表示 RFC 6238 / Key URI Format 支持的 TOTP HMAC 哈希算法枚举；
// 零值 OTPAuthAlgoInvalid 严格失败关闭（在 OTPAuthSpec 中留空时规范化为 SHA1）。
//
//xops:opaque
//xops:failclosed
type OTPAuthAlgorithm uint8

const (
	// OTPAuthAlgoInvalid 为无效算法零值（失败关闭）。
	OTPAuthAlgoInvalid OTPAuthAlgorithm = iota
	// OTPAuthSHA1 表示 HMAC-SHA1（RFC 6238 默认算法）。
	OTPAuthSHA1
	// OTPAuthSHA256 表示 HMAC-SHA256。
	OTPAuthSHA256
	// OTPAuthSHA512 表示 HMAC-SHA512。
	OTPAuthSHA512
)

// ParseOTPAuthAlgorithm 按大小写不敏感方式解析 SHA1/SHA256/SHA512 规范算法名。
func ParseOTPAuthAlgorithm(raw string) (OTPAuthAlgorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "SHA1":
		return OTPAuthSHA1, nil
	case "SHA256":
		return OTPAuthSHA256, nil
	case "SHA512":
		return OTPAuthSHA512, nil
	default:
		return OTPAuthAlgoInvalid, domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "algorithm"), domi18n.BoundStr("value", raw))
	}
}

// IsValid 报告算法枚举是否为受支持的 SHA1/SHA256/SHA512 之一。
func (a OTPAuthAlgorithm) IsValid() bool {
	return a >= OTPAuthSHA1 && a <= OTPAuthSHA512
}

// IsZero 报告算法枚举是否为零值 OTPAuthAlgoInvalid。
func (a OTPAuthAlgorithm) IsZero() bool { return a == OTPAuthAlgoInvalid }

// String 返回与 otpauth://totp 查询参数对齐的大写算法名；无效值返回 "invalid"。
func (a OTPAuthAlgorithm) String() string {
	switch a {
	case OTPAuthSHA1:
		return "SHA1"
	case OTPAuthSHA256:
		return "SHA256"
	case OTPAuthSHA512:
		return "SHA512"
	default:
		return "invalid"
	}
}

// AppendText 将有效算法名追加至 dst；无效零值失败关闭返回 ErrInvalidOTPAuth。
func (a OTPAuthAlgorithm) AppendText(dst []byte) ([]byte, error) {
	if !a.IsValid() {
		return nil, ErrInvalidOTPAuth
	}
	return append(dst, a.String()...), nil
}

// MarshalText 编码有效算法名。
func (a OTPAuthAlgorithm) MarshalText() ([]byte, error) { return a.AppendText(nil) }

// UnmarshalText 从文本解码算法名，拒绝 nil 接收者与未知算法。
func (a *OTPAuthAlgorithm) UnmarshalText(text []byte) error {
	if a == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseOTPAuthAlgorithm(string(text))
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// OTPAuthSpec 描述规范化 otpauth://totp/... URI 的非机密元数据参数（ADR-020）：
//   - Account 为必填账户名（禁止控制字符、非法 UTF-8 或超长）；
//   - Issuer 为可选签发者名（禁止冒号 ':'、控制字符、非法 UTF-8 或超长）；
//   - Algorithm 留零值默认 OTPAuthSHA1；Digits 留 0 默认 6（合法范围 6..10）；
//   - Period 留 0 默认 30 秒（合法范围 1..86400）。
type OTPAuthSpec struct {
	Issuer    string
	Account   string
	Algorithm OTPAuthAlgorithm
	Digits    int
	Period    int64
}

type resolvedOTPAuthSpec struct {
	encIssuer  string
	encAccount string
	algoName   string
	digits     int
	period     int64
}

// WithCanonicalOTPAuthURI 校验借用的原始 RFC 4648 Base32 种子与 spec 参数，
// 在 Do 保护作用域内直接读取 seed.raw 拼装与 sshnet/dial/auth_totp.go 100% 兼容的规范
// otpauth://totp/<label>?secret=<BASE32>[&issuer=<issuer>]&algorithm=<ALGO>&digits=<D>&period=<P> URI，
// 并以新作用域借用 *SecretBox 交付给同步回调 fn；退出前无条件清零全部中间字节缓冲。
//
// 本函数不标注 //xops:secretuse，允许非明文消费白名单包（如 usecase/inventory.EnrollTOTP）安全完成注册。
//
//xops:syncclosure
//xops:borrowed
func WithCanonicalOTPAuthURI(
	//xops:borrowed
	seed *SecretBox,
	spec OTPAuthSpec,
	fn func(uriBox *SecretBox) error,
) error {
	if fn == nil {
		return ErrNilCallback
	}
	if err := checkSeedBoxReadable(seed); err != nil {
		return err
	}
	resolved, err := validateAndResolveOTPAuthSpec(spec)
	if err != nil {
		return err
	}
	var uriBytes []byte
	var buildErr error
	Do(func() {
		uriBytes, buildErr = buildCanonicalOTPAuthBytes(seed.raw, resolved)
	})
	defer clear(uriBytes)
	if buildErr != nil {
		return buildErr
	}
	return WithBytes(uriBytes, func(box *SecretBox) error { return fn(box) })
}

func checkSeedBoxReadable(seed *SecretBox) error {
	if seed == nil {
		return ErrSecretInvalid
	}
	if seed.wiped {
		return ErrSecretWiped
	}
	if !seed.valid {
		return ErrSecretInvalid
	}
	return nil
}

func validateAndResolveOTPAuthSpec(spec OTPAuthSpec) (resolvedOTPAuthSpec, error) {
	if err := validateOTPAuthLabelPart("account", spec.Account, false, false); err != nil {
		return resolvedOTPAuthSpec{}, err
	}
	if err := validateOTPAuthLabelPart("issuer", spec.Issuer, true, true); err != nil {
		return resolvedOTPAuthSpec{}, err
	}
	algo := spec.Algorithm
	if algo == OTPAuthAlgoInvalid {
		algo = OTPAuthSHA1
	} else if !algo.IsValid() {
		return resolvedOTPAuthSpec{}, domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "algorithm"), domi18n.Uint64("value", uint64(algo)))
	}
	digits := spec.Digits
	if digits == 0 {
		digits = defaultOTPAuthDigits
	} else if digits < minOTPAuthDigits || digits > maxOTPAuthDigits {
		return resolvedOTPAuthSpec{}, domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "digits"), domi18n.Int("min", minOTPAuthDigits), domi18n.Int("max", maxOTPAuthDigits))
	}
	period := spec.Period
	if period == 0 {
		period = defaultOTPAuthPeriod
	} else if period < 1 || period > maxOTPAuthPeriod {
		return resolvedOTPAuthSpec{}, domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "period"), domi18n.Int("min", 1), domi18n.Int("max", maxOTPAuthPeriod))
	}
	return resolvedOTPAuthSpec{
		encIssuer:  percentEncodeRFC3986(spec.Issuer),
		encAccount: percentEncodeRFC3986(spec.Account),
		algoName:   algo.String(),
		digits:     digits,
		period:     period,
	}, nil
}

func validateOTPAuthLabelPart(field, raw string, allowEmpty, forbidColon bool) error {
	if raw == "" {
		if allowEmpty {
			return nil
		}
		return domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", field))
	}
	if len(raw) > maxOTPAuthLabelBytes || !utf8.ValidString(raw) {
		return domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", field))
	}
	for i := range len(raw) {
		c := raw[i]
		if c < 0x20 || c == 0x7f || (forbidColon && c == ':') {
			return domi18n.EF(ErrInvalidOTPAuth, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", field))
		}
	}
	return nil
}

// buildCanonicalOTPAuthBytes 在 Do 临界区内校验/规范化 Base32 种子并直接以 []byte 拼装规范 URI，
// 避免将任何明文种子转为不可变 Go string。
func buildCanonicalOTPAuthBytes(rawSeed []byte, spec resolvedOTPAuthSpec) ([]byte, error) {
	cleaned, err := normalizeBase32RFC4648(rawSeed)
	defer clear(cleaned)
	if err != nil {
		return nil, err
	}
	capHint := 80 + len(spec.encIssuer)*2 + len(spec.encAccount) + len(cleaned)
	out := make([]byte, 0, capHint)
	out = append(out, "otpauth://totp/"...)
	if spec.encIssuer != "" {
		out = append(out, spec.encIssuer...)
		out = append(out, ':')
	}
	out = append(out, spec.encAccount...)
	out = append(out, "?secret="...)
	out = append(out, cleaned...)
	if spec.encIssuer != "" {
		out = append(out, "&issuer="...)
		out = append(out, spec.encIssuer...)
	}
	out = append(out, "&algorithm="...)
	out = append(out, spec.algoName...)
	out = append(out, "&digits="...)
	out = strconv.AppendInt(out, int64(spec.digits), 10)
	out = append(out, "&period="...)
	out = strconv.AppendInt(out, spec.period, 10)
	return out, nil
}

// normalizeBase32RFC4648 纯 Go 实现 RFC 4648 Base32 校验与大写无填充规范化（零 encoding/base32 依赖）：
// 容忍 ASCII 空白、连字符 '-' 与末尾合规 '=' 填充，严格拒绝非法字符、非末尾填充、
// 非法 5-bit 残余长度（1/3/6 mod 8）以及末字节非零未使用低位比特。
func normalizeBase32RFC4648(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxOTPAuthSeedBytes {
		return nil, ErrInvalidBase32
	}
	cleaned := make([]byte, 0, len(raw))
	padCount := 0
	var lastVal byte
	for _, c := range raw {
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-' {
			continue
		}
		if c == '=' {
			padCount++
			continue
		}
		if padCount > 0 {
			clear(cleaned)
			return nil, ErrInvalidBase32
		}
		norm, val, ok := decodeBase32Symbol(c)
		if !ok {
			clear(cleaned)
			return nil, ErrInvalidBase32
		}
		cleaned = append(cleaned, norm)
		lastVal = val
	}
	if !isValidBase32Shape(len(cleaned), padCount, lastVal) {
		clear(cleaned)
		return nil, ErrInvalidBase32
	}
	return cleaned, nil
}

func decodeBase32Symbol(c byte) (norm byte, val byte, ok bool) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	switch {
	case c >= 'A' && c <= 'Z':
		idx := c - 'A'
		return alphabet[idx], idx, true
	case c >= 'a' && c <= 'z':
		idx := c - 'a'
		return alphabet[idx], idx, true
	case c >= '2' && c <= '7':
		idx := c - '2' + 26
		return alphabet[idx], idx, true
	default:
		return 0, 0, false
	}
}

func isValidBase32Shape(dataLen, padCount int, lastVal byte) bool {
	if dataLen == 0 {
		return false
	}
	if padCount > 0 && (dataLen+padCount)%8 != 0 {
		return false
	}
	switch dataLen % 8 {
	case 0:
		return padCount == 0
	case 2:
		return (padCount == 0 || padCount == 6) && lastVal&0x03 == 0
	case 4:
		return (padCount == 0 || padCount == 4) && lastVal&0x0F == 0
	case 5:
		return (padCount == 0 || padCount == 3) && lastVal&0x01 == 0
	case 7:
		return (padCount == 0 || padCount == 1) && lastVal&0x07 == 0
	default:
		return false
	}
}

// percentEncodeRFC3986 按 RFC 3986 §2.3 对非保留字节执行大写 %XX 百分比编码（纯 Go，零 net/url 依赖）。
func percentEncodeRFC3986(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if isRFC3986Unreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&0x0f])
	}
	return b.String()
}

func isRFC3986Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
