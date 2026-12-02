// Package invgraph 为 core/domain/inventory 提供无环叶级纯函数算子：
// 涵盖资产标识符/密钥路径/指纹/正则字符集归一化、跨命名空间 ProxyJump Tarjan SCC 环路与深度校验、
// 拓扑跳板链求解、导入冲突与别名碰撞检测，以及通用编解码与规范二进制写入原语。
//
// 本包恪守 core/domain/** 纯数学零副作用铁律（零 os/net/context/sync/reflect），
// 仅依赖白名单标准库与下层纯领域包（core/domain/i18n）。
package invgraph

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	// DefaultMaxJumpDepth 表示默认允许的最大 ProxyJump 跳板深度。
	DefaultMaxJumpDepth = 16
	// MaxIDLen 表示资产标识符、别名、标签与目标键名称的最大字节长度。
	MaxIDLen = 128
	// MaxDescriptionBytes 表示资产单行描述的最大字节长度。
	MaxDescriptionBytes = 512
	// MaxKeyPathBytes 表示私钥/证书/来源文件路径的最大字节长度。
	MaxKeyPathBytes = 1024
	// MaxCommandBytes 表示质询应答外部命令或单个参数的最大字节长度。
	MaxCommandBytes = 2048
	// MaxCommandArgs 表示质询应答外部命令的最大参数个数。
	MaxCommandArgs = 64
	// MaxPatternBytes 表示质询应答正则表达式的最大字节长度。
	MaxPatternBytes = 512
	// MaxPrivilegePromptPatternBytes 表示持久化提权策略自定义口令提示正则的最大字节长度。
	MaxPrivilegePromptPatternBytes = 256
	// MaxAuthCompositeDepth 表示 AuthComposite 最大允许嵌套深度。
	MaxAuthCompositeDepth = 4
	// MaxCertPaths 表示单私钥认证允许绑定的最大证书路径数量。
	MaxCertPaths = 32
	// MaxAllowedAgentFingerprints 表示单个 AuthAgent 允许绑定的最大公钥指纹过滤条目数。
	MaxAllowedAgentFingerprints = 64
	// MaxTagsOrAliases 表示单实体允许声明的最大标签或别名数量。
	MaxTagsOrAliases = 64
	// MaxFormatNameLen 表示 ImportBundle 来源格式名称的最大字节长度。
	MaxFormatNameLen = 64
	// MaxWarningMsgBytes 表示导入告警单行消息的最大字节长度。
	MaxWarningMsgBytes = 512
	// MaxAgentSpecBytes 表示 SSH Agent 规格字符串的最大字节长度。
	MaxAgentSpecBytes = 512
	// SHA256FingerprintTag 表示 OpenSSH SHA-256 公钥指纹固定前缀。
	SHA256FingerprintTag = "SHA256:"
	// SHA256FingerprintB64 表示 32 字节摘要无填充标准 Base64 长度。
	SHA256FingerprintB64 = 43

	forbiddenIDChars      = "@:/\\,;|&$`<>(){}!'\"*?[]"
	forbiddenCmdShellMeta = ";|&$`\r\n"
)

// IsForbiddenRune 报告码点是否为控制字符、Unicode Cf 格式/Bidi 字符或行/段分隔符。
func IsForbiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// HasForbiddenText 报告字符串是否包含非法 UTF-8 或被禁止的控制/格式字符。
func HasForbiddenText(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, IsForbiddenRune)
}

// HasSpaceOrForbidden 报告字符串是否包含空白或任意被禁止的控制/格式字符。
func HasSpaceOrForbidden(s string) bool {
	return HasForbiddenText(s) || strings.ContainsFunc(s, unicode.IsSpace)
}

// SanitizeSingleLine 校验字符串长度与字符合法性（禁止换行、控制/格式字符与非法 UTF-8）。
func SanitizeSingleLine(s string, maxBytes int) (string, error) {
	if len(s) > maxBytes || HasForbiddenText(s) {
		return "", domi18n.E(domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
	}
	return s, nil
}

func hasInvalidAssetIdentDots(raw string) bool {
	return raw[0] == '.' || raw[len(raw)-1] == '.' || strings.Contains(raw, "..")
}

// IsValidAssetIdent 纯布尔判定资产标识符是否满足全部字符集及可选 INV-ID1（禁 openssh: 前缀、首尾点/双点与裸 IP）约束。
func IsValidAssetIdent(raw string, forbidOpenSSH bool) bool {
	if raw == "" || len(raw) > MaxIDLen || HasSpaceOrForbidden(raw) || raw == "." || raw == ".." ||
		raw[0] == '-' || strings.EqualFold(raw, "none") || strings.ContainsAny(raw, forbiddenIDChars) {
		return false
	}
	if forbidOpenSSH && (hasInvalidAssetIdentDots(raw) || (len(raw) >= 8 && strings.EqualFold(raw[:8], "openssh:")) || IsBareIPLiteral(raw)) {
		return false
	}
	return true
}

// ValidateAssetIdent 校验资产标识符、别名、标签与规则名称的安全字符集约束；
// 当 forbidOpenSSH 为 true 时同时强制 INV-ID1（禁止 openssh: 前缀、首尾点/双点与裸 IP 字面量，杜绝节点改 IP 后劫持旧 IP 流量）。
func ValidateAssetIdent(raw string, forbidOpenSSH bool, baseErr error) error {
	if raw == "" || len(raw) > MaxIDLen || HasSpaceOrForbidden(raw) || raw == "." || raw == ".." ||
		raw[0] == '-' || strings.EqualFold(raw, "none") || strings.ContainsAny(raw, forbiddenIDChars) {
		return domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
	if forbidOpenSSH && (hasInvalidAssetIdentDots(raw) || (len(raw) >= 8 && strings.EqualFold(raw[:8], "openssh:")) || IsBareIPLiteral(raw)) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "asset_id"), domi18n.BoundStr("value", raw))
	}
	return nil
}

// ValidateKeyFileSpec 校验并裁剪私钥/证书文件路径规格（禁止模板占位符、~other 展开与保留字 "none"）。
func ValidateKeyFileSpec(raw string, baseErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > MaxKeyPathBytes || HasForbiddenText(raw) || strings.EqualFold(t, "none") ||
		strings.ContainsRune(t, '%') || strings.Contains(t, "${") ||
		(strings.HasPrefix(t, "~") && t != "~" && !strings.HasPrefix(t, "~/") && !strings.HasPrefix(t, `~\`)) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "key_path"), domi18n.BoundStr("value", raw))
	}
	return t, nil
}

// ValidateAgentSpec 校验并裁剪 SSH Agent 规格文本。
func ValidateAgentSpec(raw string, baseErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > MaxAgentSpecBytes || HasForbiddenText(raw) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "agent_spec"), domi18n.BoundStr("value", raw))
	}
	return t, nil
}

// ValidateOpenSSHOriginMeta 校验 OpenSSH 节点来源的 Host 模式/别名与来源文件路径。
func ValidateOpenSSHOriginMeta(token, sourceFile string, baseErr error) (string, string, error) {
	t := strings.TrimSpace(token)
	if t == "" || len(t) > MaxIDLen || HasSpaceOrForbidden(t) {
		return "", "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "openssh_origin"), domi18n.BoundStr("value", token))
	}
	src, err := SanitizeSingleLine(strings.TrimSpace(sourceFile), MaxKeyPathBytes)
	if err != nil {
		return "", "", domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "source_file"))
	}
	return t, src, nil
}

// ValidateOpenSSHJumpAlias 校验 OpenSSH 跳板图顶点的 Host 别名文本。
func ValidateOpenSSHJumpAlias(alias string, baseErr error) (string, error) {
	t := strings.TrimSpace(alias)
	if t == "" || len(t) > MaxIDLen || HasSpaceOrForbidden(t) || strings.EqualFold(t, "none") {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "openssh_alias"), domi18n.BoundStr("value", alias))
	}
	return t, nil
}

// FormatKeyFingerprint 将 32 字节 SHA-256 摘要格式化为规范 OpenSSH 公钥指纹文本。
func FormatKeyFingerprint(sum [sha256.Size]byte) string {
	return SHA256FingerprintTag + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ParseKeyFingerprint 严格解析 OpenSSH SHA-256 公钥指纹，返回 32 字节摘要与规范文本。
func ParseKeyFingerprint(raw string, baseErr error) ([sha256.Size]byte, string, error) {
	var sum [sha256.Size]byte
	b64, ok := strings.CutPrefix(raw, SHA256FingerprintTag)
	if !ok || HasSpaceOrForbidden(raw) || len(b64) != SHA256FingerprintB64 {
		return sum, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "fingerprint"), domi18n.BoundStr("value", raw))
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(b64)
	if err != nil || len(decoded) != sha256.Size {
		return sum, "", domi18n.EF(baseErr, domi18n.KeyCommonBase64DecodeFailed)
	}
	copy(sum[:], decoded)
	return sum, FormatKeyFingerprint(sum), nil
}

// CanonicalizeStores 校验已知凭据存储名称切片并按字典序升序去重。
func CanonicalizeStores(raw []string, baseErr error) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if slices.ContainsFunc(raw, func(s string) bool { return s == "" || len(s) > MaxIDLen || HasSpaceOrForbidden(s) }) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "known_stores"))
	}
	out := slices.Clone(raw)
	slices.Sort(out)
	return slices.Compact(out), nil
}

// CompileBoundedRegex 校验默认长度上限（MaxPatternBytes）与字符集并编译有界 Go RE2 正则表达式。
func CompileBoundedRegex(pat string, required bool, baseErr error) (*regexp.Regexp, error) {
	return CompileBoundedRegexMax(pat, required, MaxPatternBytes, baseErr)
}

// CompileBoundedRegexMax 按指定最大字节数上限校验长度与字符集并编译有界 Go RE2 正则表达式。
func CompileBoundedRegexMax(pat string, required bool, maxBytes int, baseErr error) (*regexp.Regexp, error) {
	if pat == "" {
		if required {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "pattern"))
		}
		return nil, nil
	}
	if maxBytes <= 0 || len(pat) > maxBytes || HasForbiddenText(pat) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "pattern"))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyInventoryRegexCompileFailed)
	}
	return re, nil
}

// ValidateChallengeCommand 校验质询应答外部命令与参数切片（拒绝 Shell 元字符、控制字符与越界长度）。
func ValidateChallengeCommand(command string, args []string, baseErr error) (string, []string, error) {
	cmd := strings.TrimSpace(command)
	if cmd == "" || len(cmd) > MaxCommandBytes || HasForbiddenText(command) || strings.ContainsAny(cmd, forbiddenCmdShellMeta) || len(args) > MaxCommandArgs ||
		slices.ContainsFunc(args, func(a string) bool { return len(a) > MaxCommandBytes || HasForbiddenText(a) }) {
		return "", nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command/args"))
	}
	return cmd, slices.Clone(args), nil
}

// MapSliceErr 将可能失败的映射函数依次应用到切片每个元素上。
func MapSliceErr[A, B any](in []A, fn func(A) (B, error)) ([]B, error) {
	out := make([]B, len(in))
	for i, item := range in {
		v, err := fn(item)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// AllMatch 报告切片全部元素是否均满足谓词 fn。
func AllMatch[T any](items []T, fn func(T) bool) bool {
	for _, x := range items {
		if !fn(x) {
			return false
		}
	}
	return true
}

// EnumName 按 0 基索引查询枚举名称，越界返回 fallback。
func EnumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

// ParseEnumByName 大小写无关地解析 [lo, hi] 范围内的 uint8 枚举名称。
func ParseEnumByName[T ~uint8](raw string, lo, hi, zero T, nameFn func(T) string, baseErr error) (T, error) {
	if !HasForbiddenText(raw) {
		for norm, v := strings.ToLower(strings.TrimSpace(raw)), lo; v <= hi; v++ {
			if nameFn(v) == norm {
				return v, nil
			}
		}
	}
	return zero, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

// AppendValidText 在有效时追加文本至 b，否则返回 baseErr。
func AppendValidText(b []byte, valid bool, text string, baseErr error) ([]byte, error) {
	if !valid {
		return nil, baseErr
	}
	return append(b, text...), nil
}

// UnmarshalText 反序列化文本值对象；失败时重置接收者为零值。
func UnmarshalText[T any](dst *T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	var zero T
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

// UnmarshalJSON 执行失败关闭的 JSON/v2 反序列化（拒绝顶层 null，失败保持零值）。
func UnmarshalJSON[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONWithOpts(dst, dec, nilErr, baseErr, build)
}

// UnmarshalJSONStrict 执行严格失败关闭的 JSON/v2 反序列化（拒绝顶层 null 与未知字段，失败保持零值）。
func UnmarshalJSONStrict[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONWithOpts(dst, dec, nilErr, baseErr, build, jsonv2.RejectUnknownMembers(true))
}

func unmarshalJSONWithOpts[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error), opts ...jsonv2.Options) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	var zero T
	*dst = zero
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden)
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, opts...); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err == nil {
		*dst = parsed
	}
	return err
}

// UnmarshalJSONVal 解码并返回多态 JSON/v2 值对象。
func UnmarshalJSONVal[T, W any](dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) (T, error) {
	var out T
	return out, UnmarshalJSON(&out, dec, nilErr, baseErr, build)
}

// MarshalWire 使用构造器将领域值转为 wire 后编码至 JSON/v2 流。
func MarshalWire[T, W any](enc *jsontext.Encoder, v T, nilWriterErr error, build func(T) (W, error)) error {
	if enc == nil {
		return nilWriterErr
	}
	w, err := build(v)
	return MarshalValidWire(enc, err == nil, err, w)
}

// MarshalValidWire 在 valid 为 true 时编码 wire，否则失败关闭返回 invalidErr。
func MarshalValidWire[W any](enc *jsontext.Encoder, valid bool, invalidErr error, wire W) error {
	if !valid {
		return invalidErr
	}
	return jsonv2.MarshalEncode(enc, wire)
}

// IndexUnique 校验实体切片全部有效且键唯一，随后按键确定性升序排序并返回集合索引。
func IndexUnique[T any, K comparable](raw []T, valid func(T) bool, keyOf func(T) K, cmpKey func(K, K) int, badErr, dupErr error) ([]T, map[K]bool, error) {
	out, seen := make([]T, len(raw)), make(map[K]bool, len(raw))
	for i, item := range raw {
		if !valid(item) {
			return nil, nil, domi18n.EF(badErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "items"), domi18n.Int("index", i))
		}
		k := keyOf(item)
		if seen[k] {
			return nil, nil, domi18n.EF(dupErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "asset_id"), domi18n.BoundStr("value", fmt.Sprint(k)))
		}
		seen[k], out[i] = true, item
	}
	slices.SortFunc(out, func(a, b T) int { return cmpKey(keyOf(a), keyOf(b)) })
	return out, seen, nil
}

// MaskFlags 将一组布尔存在位编码为紧凑位掩码，用于封闭和类型 JSON 变体字段互斥检查。
func MaskFlags(flags ...bool) uint8 {
	var m uint8
	for i, f := range flags {
		if f {
			m |= 1 << i
		}
	}
	return m
}

// CanonicalEncoder 提供零反射长度前缀规范字节写入原语，供认证方式摘要编码使用。
type CanonicalEncoder struct {
	w   io.Writer
	err error
}

// NewCanonicalEncoder 构造绑定至 w 的规范字节写入器。
func NewCanonicalEncoder(w io.Writer) *CanonicalEncoder { return &CanonicalEncoder{w: w} }

// Err 返回写入期间遇到的首个错误。
func (e *CanonicalEncoder) Err() error { return e.err }

// WriteRaw 写入原始字节序列。
func (e *CanonicalEncoder) WriteRaw(p []byte) {
	if e.err == nil && len(p) > 0 {
		_, e.err = e.w.Write(p)
	}
}

// WriteUint8 写入单字节无符号整数。
func (e *CanonicalEncoder) WriteUint8(v uint8) { e.WriteRaw([]byte{v}) }

// WriteUint64 以大端 8 字节写入无符号整数。
func (e *CanonicalEncoder) WriteUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.WriteRaw(buf[:])
}

// WriteString 以长度前缀写入字符串。
func (e *CanonicalEncoder) WriteString(s string) {
	e.WriteUint64(uint64(len(s)))
	e.WriteRaw([]byte(s))
}

// WriteStringers 以数量及逐项字符串形式写入 fmt.Stringer 切片。
func WriteStringers[T fmt.Stringer](e *CanonicalEncoder, items []T) {
	e.WriteUint64(uint64(len(items)))
	for _, x := range items {
		e.WriteString(x.String())
	}
}
