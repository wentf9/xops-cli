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

type LegacyPassReadRequest struct {
	StoreID          string
	ItemID           string
	Prefix           string
	Command          string
	Args             []string
	WorkDir          algebraic.Option[pathalg.LocalDir]
	Env              map[string]string
	Timeout          algebraic.Option[algebraic.Duration]
	NonInteractive   bool
	IsHelperProtocol bool
}

type ExpiryPolicy struct {
	Clock          ports.Clock
	IncludeExpired bool
}

type LegacyHelperV1ReadRequest struct {
	StoreID        string
	ItemID         string
	Command        string
	Args           []string
	WorkDir        algebraic.Option[pathalg.LocalDir]
	Env            map[string]string
	Timeout        algebraic.Option[algebraic.Duration]
	NonInteractive bool
	Expiry         algebraic.Option[ExpiryPolicy]
}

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

// ReadLegacyPassSecret 按旧版契约完整保留 `pass show` 原始字节（绝不裁剪尾换行），回调退出前清零输出缓冲。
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

// ReadLegacyHelperV1Secret 按旧版 helper v1 协议（argv 追加 "get"、stdin 传 camelCase JSON protocolVersion=1/storeID/itemID）读取 Base64 凭据并清零中间缓冲。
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
	expPolicy, hasExpiry := req.Expiry.Get()
	var clock ports.Clock
	if hasExpiry {
		clock = expPolicy.Clock
	}
	raw, meta, err := decodeLegacyHelperV1Output(res, clock)
	if err != nil {
		return LegacyHelperV1Meta{}, err
	}
	defer clear(raw)
	if meta.Expired && (!hasExpiry || !expPolicy.IncludeExpired) {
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
