package muxdaemon

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	HandshakeVersion         uint32 = 2
	MaxHandshakePayloadBytes        = 256 << 10
)

type HandshakeSpec struct {
	Version              uint32               `json:"version"`
	DNSServers           []string             `json:"dns_servers,omitzero"`
	PolicyProfile        string               `json:"policy_profile,omitzero"`
	Locale               string               `json:"locale,omitzero"`
	TargetSpec           string               `json:"target_spec"`
	CLIOptions           option.OptionLayer   `json:"cli_options,omitzero"`
	Forwards             []engine.ForwardSpec `json:"forwards,omitzero"`
	SocketPath           string               `json:"socket_path,omitzero"`
	CommandArgs          []string             `json:"command_args,omitzero"`
	Subsystem            string               `json:"subsystem,omitzero"`
	NoCommand            bool                 `json:"no_command,omitzero"`
	MasterOnly           bool                 `json:"master_only,omitzero"`
	ExplicitForwardAgent bool                 `json:"explicit_forward_agent,omitzero"`
	ExplicitForwardX11   bool                 `json:"explicit_forward_x11,omitzero"`
	InteractiveDetach    bool                 `json:"interactive_detach,omitzero"`
	VerboseLevel         uint8                `json:"verbose_level,omitzero"`
	Quiet                bool                 `json:"quiet,omitzero"`
}

type HandshakeForwardReceipt struct {
	Direction  engine.ForwardDirection `json:"direction"`
	BindAddr   string                  `json:"bind_addr"`
	TargetAddr string                  `json:"target_addr,omitzero"`
}

type HandshakeReceipt struct {
	Version        uint32                    `json:"version"`
	Ready          bool                      `json:"ready"`
	PID            uint32                    `json:"pid,omitzero"`
	SocketPath     string                    `json:"socket_path,omitzero"`
	ReusedExisting bool                      `json:"reused_existing,omitzero"`
	Forwards       []HandshakeForwardReceipt `json:"forwards,omitzero"`
	ErrorCode      string                    `json:"error_code,omitzero"`
	Error          string                    `json:"error,omitzero"`
}

type HandshakeTransport interface {
	ReadSpec(ctx context.Context) (HandshakeSpec, error)
	WriteReceipt(ctx context.Context, receipt HandshakeReceipt) error
	Close() error
}

type DetachController interface {
	PrepareInteractiveDetach() error
	CompleteDetach() error
}

func (s HandshakeSpec) Validate() error {
	if s.Version != HandshakeVersion {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeVersion, i18n.Int("version", int(s.Version)))
	}
	if strings.TrimSpace(s.TargetSpec) == "" {
		return i18n.EF(ErrInvalidConfig, i18n.KeyMuxDaemonMissingTarget)
	}
	if s.VerboseLevel > engine.DiagnosticLevelMax {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "verbose_level"))
	}
	if err := s.CLIOptions.Validate(); err != nil {
		return i18n.WrapS(ErrInvalidConfig, err, i18n.KeyMuxDaemonInvalidCLIOpts)
	}
	for i, srv := range s.DNSServers {
		if _, err := domdns.ParseServerSpec(srv); err != nil {
			return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "dns_servers"), domi18n.Int("index", i))
		}
	}
	for i, fwd := range s.Forwards {
		if !fwd.IsValid() {
			return i18n.EF(ErrInvalidConfig, i18n.KeyMuxDaemonInvalidForward, i18n.Int("index", i))
		}
	}
	if s.SocketPath != "" {
		if _, err := pathalg.ParseLocalSourcePath(strings.TrimSpace(s.SocketPath)); err != nil {
			return i18n.WrapS(ErrInvalidConfig, err, i18n.KeyMuxDaemonInvalidSocketPath)
		}
	}
	return nil
}

func (r HandshakeReceipt) Validate() error {
	if r.Version != HandshakeVersion {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeVersion, i18n.Int("version", int(r.Version)))
	}
	if !r.Ready && strings.TrimSpace(r.Error) == "" && strings.TrimSpace(r.ErrorCode) == "" {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	return nil
}

type PayloadHandshakeConn interface {
	ReadPayload(ctx context.Context) ([]byte, error)
	WriteReceipt(ctx context.Context, receipt []byte) error
	Close() error
}

func MarshalHandshakeSpec(spec HandshakeSpec) ([]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeBytes(spec)
}

func UnmarshalHandshakeSpec(raw []byte) (HandshakeSpec, error) {
	if err := validateHandshakeBytes(raw); err != nil {
		return HandshakeSpec{}, err
	}
	var spec HandshakeSpec
	if err := jsonv2.Unmarshal(raw, &spec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return HandshakeSpec{}, i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeDecode)
	}
	if err := spec.Validate(); err != nil {
		return HandshakeSpec{}, err
	}
	return spec, nil
}

func MarshalHandshakeReceipt(receipt HandshakeReceipt) ([]byte, error) {
	if err := receipt.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeBytes(receipt)
}

func UnmarshalHandshakeReceipt(raw []byte) (HandshakeReceipt, error) {
	if err := validateHandshakeBytes(raw); err != nil {
		return HandshakeReceipt{}, err
	}
	var receipt HandshakeReceipt
	if err := jsonv2.Unmarshal(raw, &receipt, jsonv2.RejectUnknownMembers(true)); err != nil {
		return HandshakeReceipt{}, i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeDecode)
	}
	if err := receipt.Validate(); err != nil {
		return HandshakeReceipt{}, err
	}
	return receipt, nil
}

func marshalHandshakeBytes(payload any) ([]byte, error) {
	raw, err := jsonv2.Marshal(payload, jsonv2.Deterministic(true))
	if err != nil {
		return nil, i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeEncode)
	}
	if len(raw) > MaxHandshakePayloadBytes {
		return nil, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakePayloadLimit, i18n.Int("max", MaxHandshakePayloadBytes))
	}
	return raw, nil
}

func validateHandshakeBytes(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	if len(trimmed) > MaxHandshakePayloadBytes {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakePayloadLimit, i18n.Int("max", MaxHandshakePayloadBytes))
	}
	return nil
}

type payloadHandshakeTransport struct {
	conn PayloadHandshakeConn
}

func NewPayloadHandshakeTransport(conn PayloadHandshakeConn) HandshakeTransport {
	return &payloadHandshakeTransport{conn: conn}
}

func (t *payloadHandshakeTransport) ReadSpec(ctx context.Context) (HandshakeSpec, error) {
	if t.conn == nil {
		return HandshakeSpec{}, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	raw, err := t.conn.ReadPayload(ctx)
	if err != nil {
		return HandshakeSpec{}, i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeDecode)
	}
	return UnmarshalHandshakeSpec(raw)
}

func (t *payloadHandshakeTransport) WriteReceipt(ctx context.Context, receipt HandshakeReceipt) error {
	if t.conn == nil {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeEncode)
	}
	raw, err := MarshalHandshakeReceipt(receipt)
	if err != nil {
		return err
	}
	if err := t.conn.WriteReceipt(ctx, raw); err != nil {
		return i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeEncode)
	}
	return nil
}

func (t *payloadHandshakeTransport) Close() error {
	if t.conn == nil {
		return nil
	}
	return t.conn.Close()
}

func WriteErrorReceipt(ctx context.Context, tr HandshakeTransport, errCode string, cause error) error {
	if tr == nil {
		return nil
	}
	msg := "detached mux startup failed"
	if cause != nil {
		msg = cause.Error()
	}
	if strings.TrimSpace(errCode) == "" {
		errCode = "detached_mux_failed"
	}
	wErr := tr.WriteReceipt(ctx, HandshakeReceipt{
		Version:   HandshakeVersion,
		Ready:     false,
		ErrorCode: errCode,
		Error:     msg,
	})
	cErr := tr.Close()
	return errors.Join(wErr, cErr)
}
