package legacyvault

import (
	"bytes"
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const legacyPassNonInteractiveGPGOpts = "--batch --no-tty --pinentry-mode error"

// LegacyPassReadRequest 描述显式授权下经 ports.ProcessPort 只读拉取旧 pass 凭据的显式入参。
type LegacyPassReadRequest struct {
	StoreID          string                               // 必填：旧凭据存储标识
	ItemID           string                               // 必填：旧凭据条目标识
	Prefix           string                               // 可选：pass 存储前缀（省略默认 "xops"）
	Command          string                               // 可选：pass 命令路径或二进制名（省略默认 "pass"）
	Args             []string                             // 可选：附加参数（置于 "show" 之前）
	WorkDir          algebraic.Option[pathalg.LocalDir]   // 可选：子进程工作目录
	Env              map[string]string                    // 可选：附加环境变量
	Timeout          algebraic.Option[algebraic.Duration] // 可选：超时预算（省略默认 15s）
	NonInteractive   bool                                 // 为 true 时强制设置 PASSWORD_STORE_GPG_OPTS 禁交互
	IsHelperProtocol bool                                 // 为 true 或命令名为 xops-credential-*/pass-helper 时委托 helper v1
}

// LegacyHelperV1ReadRequest 描述显式授权下经 ports.ProcessPort 只读调用旧 helper v1 协议的显式入参。
type LegacyHelperV1ReadRequest struct {
	StoreID        string                               // 必填：旧凭据存储标识
	ItemID         string                               // 必填：旧凭据条目标识
	Command        string                               // 必填：外部助手命令路径或二进制名
	Args           []string                             // 可选：附加参数（置于 "get" 之前）
	WorkDir        algebraic.Option[pathalg.LocalDir]   // 可选：子进程工作目录
	Env            map[string]string                    // 可选：附加环境变量
	Timeout        algebraic.Option[algebraic.Duration] // 可选：超时预算（省略默认 15s）
	NonInteractive bool                                 // 透传至 helper v1 请求字段 nonInteractive
	Clock          ports.Clock                          // 可选：非 nil 时判定 expiresAt 过期状态
	IncludeExpired bool                                 // 仅 Clock 非 nil 时生效：false 跳过过期回调，true 一并回调
}

// LegacyHelperV1Meta 记录旧 helper v1 协议响应中的非敏感元数据（仅可选过期时间及过期标志）。
type LegacyHelperV1Meta struct {
	ExpiresAt algebraic.Option[time.Time]
	Expired   bool
}

type legacyHelperV1RequestWire struct {
	NonInteractive  bool   `json:"nonInteractive,omitzero"`
	ProtocolVersion int    `json:"protocolVersion"`
	StoreID         string `json:"storeID"`
	ItemID          string `json:"itemID"`
}

type legacyHelperV1ResponseWire struct {
	Secret    string     `json:"secret,omitzero"`
	ExpiresAt *time.Time `json:"expiresAt,omitzero"`
	Code      string     `json:"code,omitzero"`
	Message   string     `json:"message,omitzero"`
}

// ResolveLegacyPassPath 按旧版 pass 存储规则解析条目路径 "<prefix>/<storeID>/<itemID>"，
// 拒绝含 ".."、反斜杠、空白、控制字符或前导 "-" 的非法前缀与标识符。
func ResolveLegacyPassPath(prefix, storeID, itemID string) (string, error) {
	if err := validateLegacyProcessRef(storeID, itemID); err != nil {
		return "", err
	}
	cleanPrefix, err := normalizeLegacyPassPrefix(prefix)
	if err != nil {
		return "", err
	}
	return cleanPrefix + "/" + storeID + "/" + itemID, nil
}

// ReadLegacyPassSecret 在显式授权下通过注入的 ports.ProcessPort 执行只读 `pass show <prefix>/<store>/<item>`
// （或识别为旧 pass-helper 时委托至 ReadLegacyHelperV1Secret），完整保留原始字节（绝不裁剪尾换行），
// 在同步闭包内借出 *secret.SecretBox 并在返回前无条件清零所有子进程输出缓冲。
//
//xops:syncclosure
//xops:borrowed
func ReadLegacyPassSecret(
	ctx context.Context,
	proc ports.ProcessPort,
	req LegacyPassReadRequest,
	fn func(box *secret.SecretBox) error,
) error {
	if err := checkProcessCallBase(ctx, proc, fn); err != nil {
		return err
	}
	cmdName := strings.TrimSpace(req.Command)
	if cmdName == "" {
		cmdName = DefaultLegacyPassCommand
	}
	if isLegacyPassHelperCmd(cmdName, req.IsHelperProtocol) {
		_, err := ReadLegacyHelperV1Secret(ctx, proc, LegacyHelperV1ReadRequest{
			StoreID:        req.StoreID,
			ItemID:         req.ItemID,
			Command:        cmdName,
			Args:           req.Args,
			WorkDir:        req.WorkDir,
			Env:            req.Env,
			Timeout:        req.Timeout,
			NonInteractive: req.NonInteractive,
		}, func(box *secret.SecretBox) error { return fn(box) })
		return err
	}
	itemPath, err := ResolveLegacyPassPath(req.Prefix, req.StoreID, req.ItemID)
	if err != nil {
		return err
	}
	args := make([]string, 0, len(req.Args)+2)
	args = append(args, req.Args...)
	args = append(args, "show", itemPath)
	env := maps.Clone(req.Env)
	if req.NonInteractive {
		if env == nil {
			env = make(map[string]string, 1)
		}
		env["PASSWORD_STORE_GPG_OPTS"] = legacyPassNonInteractiveGPGOpts
	}
	procSpec, err := buildLegacyProcessSpec(cmdName, args, req.WorkDir, env, req.Timeout)
	if err != nil {
		return err
	}
	res, err := proc.Run(ctx, procSpec, nil)
	if err != nil {
		return err
	}
	raw, err := decodeLegacyPassOutput(res)
	if err != nil {
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func decodeLegacyPassOutput(res ports.ProcessResult) ([]byte, error) {
	stdout := res.Stdout()
	stderr := res.Stderr()
	defer clear(stderr)
	if !res.IsValid() {
		clear(stdout)
		return nil, i18n.EF(helper.ErrProtocol, i18n.KeyHostVaultHelperBadResponse)
	}
	if res.Truncated() {
		clear(stdout)
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Uint64("max", MaxLegacyProcessOutputBytes))
	}
	if !res.Succeeded() {
		clear(stdout)
		return nil, classifyLegacyPassFailure(stderr)
	}
	if len(stdout) == 0 {
		return nil, domi18n.WrapSentinel(ports.ErrNotFound, ports.ErrSecretNotFound)
	}
	return stdout, nil
}

// ReadLegacyHelperV1Secret 在显式授权下通过注入的 ports.ProcessPort 以旧版 helper v1 协议
// （argv 追加 "get"，stdin 写入 camelCase JSON protocolVersion=1/storeID/itemID）只读拉取凭据，
// 解码 Base64 载荷后在同步闭包内借出 *secret.SecretBox 并于返回前无条件清零所有中间缓冲。
//
//xops:syncclosure
//xops:borrowed
func ReadLegacyHelperV1Secret(
	ctx context.Context,
	proc ports.ProcessPort,
	req LegacyHelperV1ReadRequest,
	fn func(box *secret.SecretBox) error,
) (LegacyHelperV1Meta, error) {
	if err := checkProcessCallBase(ctx, proc, fn); err != nil {
		return LegacyHelperV1Meta{}, err
	}
	if err := validateLegacyProcessRef(req.StoreID, req.ItemID); err != nil {
		return LegacyHelperV1Meta{}, err
	}
	cmdName := strings.TrimSpace(req.Command)
	if cmdName == "" {
		return LegacyHelperV1Meta{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "command"))
	}
	args := make([]string, 0, len(req.Args)+1)
	args = append(args, req.Args...)
	args = append(args, "get")
	procSpec, err := buildLegacyProcessSpec(cmdName, args, req.WorkDir, req.Env, req.Timeout)
	if err != nil {
		return LegacyHelperV1Meta{}, err
	}
	reqJSON, err := jsonv2.Marshal(legacyHelperV1RequestWire{
		NonInteractive:  req.NonInteractive,
		ProtocolVersion: LegacyHelperV1ProtocolVersion,
		StoreID:         req.StoreID,
		ItemID:          req.ItemID,
	}, jsonv2.Deterministic(true))
	if err != nil {
		return LegacyHelperV1Meta{}, err
	}
	res, err := proc.Run(ctx, procSpec, bytes.NewReader(reqJSON))
	if err != nil {
		return LegacyHelperV1Meta{}, err
	}
	raw, meta, err := decodeLegacyHelperV1Output(res, req.Clock)
	if err != nil {
		return LegacyHelperV1Meta{}, err
	}
	defer clear(raw)
	if meta.Expired && !req.IncludeExpired {
		return meta, nil
	}
	if err := secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) }); err != nil {
		return LegacyHelperV1Meta{}, err
	}
	return meta, nil
}

func decodeLegacyHelperV1Output(res ports.ProcessResult, clock ports.Clock) ([]byte, LegacyHelperV1Meta, error) {
	resp, err := parseLegacyHelperV1Response(res)
	if err != nil {
		return nil, LegacyHelperV1Meta{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Secret)
	if err != nil {
		return nil, LegacyHelperV1Meta{}, i18n.EF(helper.ErrProtocol, i18n.KeyHostVaultHelperBase64Failed)
	}
	return raw, buildHelperV1Meta(resp.ExpiresAt, clock), nil
}

func parseLegacyHelperV1Response(res ports.ProcessResult) (legacyHelperV1ResponseWire, error) {
	stdout := res.Stdout()
	defer clear(stdout)
	stderr := res.Stderr()
	defer clear(stderr)
	if !res.IsValid() || res.Truncated() {
		return legacyHelperV1ResponseWire{}, i18n.EF(helper.ErrProtocol, i18n.KeyHostVaultHelperBadResponse)
	}
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		if !res.Succeeded() {
			return legacyHelperV1ResponseWire{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultHelperNonZeroExit)
		}
		return legacyHelperV1ResponseWire{}, i18n.EF(helper.ErrProtocol, i18n.KeyHostVaultHelperBadResponse)
	}
	var resp legacyHelperV1ResponseWire
	if err := jsonv2.Unmarshal(trimmed, &resp, jsonv2.RejectUnknownMembers(true)); err != nil {
		if !res.Succeeded() {
			return legacyHelperV1ResponseWire{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultHelperNonZeroExit)
		}
		return legacyHelperV1ResponseWire{}, i18n.EF(helper.ErrProtocol, i18n.KeyHostVaultHelperBadResponse)
	}
	if strings.TrimSpace(resp.Code) != "" {
		if mapped := mapLegacyHelperV1ErrorCode(resp.Code); mapped != nil {
			return legacyHelperV1ResponseWire{}, mapped
		}
	}
	if !res.Succeeded() {
		return legacyHelperV1ResponseWire{}, i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultHelperNonZeroExit)
	}
	if resp.Secret == "" {
		return legacyHelperV1ResponseWire{}, domi18n.WrapSentinel(ports.ErrNotFound, ports.ErrSecretNotFound)
	}
	return resp, nil
}

func buildHelperV1Meta(expiresAt *time.Time, clock ports.Clock) LegacyHelperV1Meta {
	if expiresAt == nil {
		return LegacyHelperV1Meta{}
	}
	exp := expiresAt.UTC()
	expired := clock != nil && !clock.Now().UTC().Before(exp)
	return LegacyHelperV1Meta{
		ExpiresAt: algebraic.Some(exp),
		Expired:   expired,
	}
}

// mapLegacyHelperV1ErrorCode 仅将受控错误码映射为规范哨兵错误，绝不回显非受控助手消息以防凭据反射泄漏。
func mapLegacyHelperV1ErrorCode(code string) error {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "ok":
		return nil
	case "not-found", "not_found":
		return domi18n.WrapSentinel(ports.ErrNotFound, ports.ErrSecretNotFound)
	case "locked":
		return ports.ErrVaultLocked
	case "denied", "permission-denied", "permission_denied":
		return ports.ErrPermissionDenied
	case "read-only", "read_only":
		return i18n.EF(ports.ErrPermissionDenied, i18n.KeyHostVaultHelperReadOnly)
	case "unavailable", "unsupported":
		return ports.ErrUnsupported
	case "invalid":
		return ports.ErrInvalidArgument
	default:
		return errors.Join(helper.ErrProtocol, ports.ErrUnsupported)
	}
}

// classifyLegacyPassFailure 仅按已知非敏感 pass/gpg 特征短语归类失败状态，严禁把原始 stderr 拼入错误。
func classifyLegacyPassFailure(stderr []byte) error {
	lower := strings.ToLower(string(stderr))
	if strings.Contains(lower, "is not in the password store") || strings.Contains(lower, "not found") {
		return domi18n.WrapSentinel(ports.ErrNotFound, ports.ErrSecretNotFound)
	}
	if strings.Contains(lower, "decryption failed") ||
		strings.Contains(lower, "pinentry") ||
		strings.Contains(lower, "inappropriate ioctl for device") {
		return ports.ErrVaultLocked
	}
	return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultHelperNonZeroExit)
}

func checkProcessCallBase(ctx context.Context, proc ports.ProcessPort, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if proc == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "ProcessPort"))
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return nil
}

func validateLegacyProcessRef(storeID, itemID string) error {
	if err := ValidateLegacyIdentifier(storeID); err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	if err := ValidateLegacyIdentifier(itemID); err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return nil
}

func normalizeLegacyPassPrefix(raw string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return DefaultLegacyPassPrefix, nil
	}
	if strings.ContainsAny(trimmed, "\\ \t\r\n\x00") || strings.HasPrefix(trimmed, "-") {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "pass_prefix"))
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "pass_prefix"))
		}
	}
	return trimmed, nil
}

func isLegacyPassHelperCmd(cmdName string, explicit bool) bool {
	if explicit {
		return true
	}
	base := lastPathSegment(cmdName)
	return strings.HasPrefix(base, "xops-credential-") || base == "pass-helper"
}

func lastPathSegment(p string) string {
	idx := strings.LastIndexAny(p, `/\`)
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

func buildLegacyProcessSpec(
	cmdName string,
	args []string,
	workDir algebraic.Option[pathalg.LocalDir],
	env map[string]string,
	timeout algebraic.Option[algebraic.Duration],
) (ports.ProcessSpec, error) {
	if timeout.IsNone() {
		timeout = algebraic.Some(algebraic.FromStdDuration(DefaultLegacyProcessTimeout))
	}
	return ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        cmdName,
		Args:           slices.Clone(args),
		WorkDir:        workDir,
		Env:            maps.Clone(env),
		Timeout:        timeout,
		MaxOutputBytes: algebraic.Some(MaxLegacyProcessOutputBytes),
	})
}
