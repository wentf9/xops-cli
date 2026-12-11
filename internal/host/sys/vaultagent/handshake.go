package vaultagent

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type HandshakeSpec struct {
	Version     int    `json:"version"`
	SocketPath  string `json:"socket_path"`
	IdleSweepMs int64  `json:"idle_sweep_ms,omitzero"`
}

type HandshakeReceipt struct {
	Ready     bool   `json:"ready"`
	PID       uint32 `json:"pid,omitzero"`
	Error     string `json:"error,omitzero"`
	ErrorCode string `json:"error_code,omitzero"`
}

const maxIdleSweepMs int64 = math.MaxInt64 / int64(time.Millisecond)

func (s HandshakeSpec) Validate() error {
	if s.Version != HandshakeVersion {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "version"))
	}
	trimmed := strings.TrimSpace(s.SocketPath)
	if trimmed == "" {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "socket_path"))
	}
	if _, err := osfs.ValidateControlSocketPath(trimmed); err != nil {
		return i18n.WrapS(ports.ErrInvalidArgument, err, i18n.KeyHostInvalidField, i18n.Str("field", "socket_path"))
	}
	if s.IdleSweepMs < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "idle_sweep_ms"))
	}
	if s.IdleSweepMs > maxIdleSweepMs {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "idle_sweep_ms"))
	}
	return nil
}

func (r HandshakeReceipt) Validate() error {
	if !r.Ready && strings.TrimSpace(r.Error) == "" && strings.TrimSpace(r.ErrorCode) == "" {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "handshake_receipt"))
	}
	return nil
}

func MarshalHandshakeSpec(spec HandshakeSpec) ([]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeJSON(spec, "handshake_spec")
}

func UnmarshalHandshakeSpec(raw []byte) (HandshakeSpec, error) {
	if err := validateHandshakeBytes(raw, "handshake_spec"); err != nil {
		return HandshakeSpec{}, err
	}
	var spec HandshakeSpec
	if err := jsonv2.Unmarshal(raw, &spec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return HandshakeSpec{}, i18n.WrapS(ports.ErrInvalidArgument, err, i18n.KeyHostInvalidField, i18n.Str("field", "handshake_spec"))
	}
	if err := spec.Validate(); err != nil {
		return HandshakeSpec{}, err
	}
	return spec, nil
}

func MarshalHandshakeReceipt(rec HandshakeReceipt) ([]byte, error) {
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeJSON(rec, "handshake_receipt")
}

func UnmarshalHandshakeReceipt(raw []byte) (HandshakeReceipt, error) {
	if err := validateHandshakeBytes(raw, "handshake_receipt"); err != nil {
		return HandshakeReceipt{}, err
	}
	var rec HandshakeReceipt
	if err := jsonv2.Unmarshal(raw, &rec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return HandshakeReceipt{}, i18n.WrapS(ports.ErrInvalidArgument, err, i18n.KeyHostInvalidField, i18n.Str("field", "handshake_receipt"))
	}
	if err := rec.Validate(); err != nil {
		return HandshakeReceipt{}, err
	}
	return rec, nil
}

func ParseHandshakeArg(args []string) (string, bool) {
	return ParseHandshakeArgWithFlag(args, DefaultHandshakeFlag)
}

func ParseHandshakeArgWithFlag(args []string, flag string) (string, bool) {
	flag = strings.TrimSpace(flag)
	if flag == "" || len(args) == 0 {
		return "", false
	}
	if args[0] == flag && len(args) == 2 {
		val := strings.TrimSpace(args[1])
		return val, val != ""
	}
	prefix := flag + "="
	if len(args) == 1 && strings.HasPrefix(args[0], prefix) {
		val := strings.TrimSpace(strings.TrimPrefix(args[0], prefix))
		return val, val != ""
	}
	return "", false
}

func ConnectAndReadHandshake(ctx context.Context, handshakeSock string) (*sys.DetachedHandshakeConn, HandshakeSpec, error) {
	if ctx == nil {
		return nil, HandshakeSpec{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, HandshakeSpec{}, err
	}
	conn, err := sys.ConnectDetachedHandshake(ctx, handshakeSock)
	if err != nil {
		return nil, HandshakeSpec{}, err
	}
	raw, err := conn.ReadPayload(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, HandshakeSpec{}, err
	}
	spec, err := UnmarshalHandshakeSpec(raw)
	if err != nil {
		_ = conn.Close()
		return nil, HandshakeSpec{}, err
	}
	return conn, spec, nil
}

func WriteHandshakeReceipt(ctx context.Context, conn *sys.DetachedHandshakeConn, rec HandshakeReceipt) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if conn == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "conn"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := MarshalHandshakeReceipt(rec)
	if err != nil {
		return err
	}
	return conn.WriteReceipt(ctx, raw)
}

func ReceiptErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, osfs.ErrSlotOccupied) {
		return ErrCodeSlotOccupied
	}
	return "serve_failed"
}

func marshalHandshakeJSON(v any, field string) ([]byte, error) {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return nil, i18n.WrapS(ports.ErrInvalidArgument, err, i18n.KeyHostInvalidField, i18n.Str("field", field))
	}
	if len(raw) > MaxHandshakePayloadBytes {
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", MaxHandshakePayloadBytes))
	}
	return raw, nil
}

func validateHandshakeBytes(raw []byte, field string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", field))
	}
	if len(trimmed) > MaxHandshakePayloadBytes {
		return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", MaxHandshakePayloadBytes))
	}
	return nil
}
