package muxdaemon

import (
	"bufio"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// HandshakeVersion 为父子进程一次性 AF_UNIX 脱离握手的当前协议版本号（ADR-019 D1；ADR-021 移除了 ssh_config_path 升至 v2）。
	HandshakeVersion uint32 = 2
	// MaxHandshakePayloadBytes 限制单帧握手 JSON 载荷的最大字节数（256 KiB，与 internal/host/sys 对齐）。
	MaxHandshakePayloadBytes = 256 << 10
)

// HandshakeSpec 描述父进程经一次性 0600 AF_UNIX 握手套接字发送给脱离后台 muxdaemon 子进程的非机密启动规格（ADR-019 D1）。
// 严禁包含任何明文凭据、口令或 Bearer Token；所有字段均为确定性 encoding/json/v2 值，零裸 time.Duration。
type HandshakeSpec struct {
	Version              uint32               `json:"version"`
	ConfigPath           string               `json:"config_path,omitzero"`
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
	InteractiveDetach    bool                 `json:"interactive_detach,omitzero"`
	VerboseLevel         uint8                `json:"verbose_level,omitzero"`
	Quiet                bool                 `json:"quiet,omitzero"`
}

// HandshakeForwardReceipt 描述脱离后台 muxdaemon 就绪回执中的单条受管转发摘要。
type HandshakeForwardReceipt struct {
	Direction  engine.ForwardDirection `json:"direction"`
	BindAddr   string                  `json:"bind_addr"`
	TargetAddr string                  `json:"target_addr,omitzero"`
}

// HandshakeReceipt 描述脱离后台 muxdaemon 子进程向父进程回传的就绪或前置失败 JSON 回执（ADR-019 D1）。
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

// HandshakeTransport 抽象一次性 AF_UNIX 握手通道的纯非 OS 读写契约（由组合根 cmd/xops 经 core/osfs 注入）。
type HandshakeTransport interface {
	ReadSpec(ctx context.Context) (HandshakeSpec, error)
	WriteReceipt(ctx context.Context, receipt HandshakeReceipt) error
	Close() error
}

// DetachController 抽象子进程侧跨平台脱离控制终端与空设备重定向契约（由组合根经 internal/host/sys 注入）。
type DetachController interface {
	// PrepareInteractiveDetach 在交互脱离模式启动初期调用（Unix 忽略 SIGHUP；非交互模式可为 no-op）。
	PrepareInteractiveDetach() error
	// CompleteDetach 在认证、ControlPath 监听、初始转发与 LocalCommand 就绪后调用：
	// 将 stdio 重定向至空设备，并在交互脱离模式下执行 Unix Setsid / Windows FreeConsole。
	CompleteDetach() error
}

// Validate 校验 HandshakeSpec 协议版本、目标主机、选项层、自定义 DNS 服务器列表、转发列表与诊断级别均合法。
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

// Validate 校验 HandshakeReceipt 协议版本与就绪/失败字段一致性。
func (r HandshakeReceipt) Validate() error {
	if r.Version != HandshakeVersion {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeVersion, i18n.Int("version", int(r.Version)))
	}
	if !r.Ready && strings.TrimSpace(r.Error) == "" && strings.TrimSpace(r.ErrorCode) == "" {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	return nil
}

// PayloadHandshakeConn 抽象帧级 JSON 字节握手连接契约（与 internal/host/sys.DetachedHandshakeConn 方法签名 1:1 对齐）。
type PayloadHandshakeConn interface {
	ReadPayload(ctx context.Context) ([]byte, error)
	WriteReceipt(ctx context.Context, receipt []byte) error
	Close() error
}

// MarshalHandshakeSpec 将 HandshakeSpec 校验并编码为确定性 JSON/v2 字节切片（<= 256 KiB，供 sys.DetachedSpawnRequest.Payload 使用）。
func MarshalHandshakeSpec(spec HandshakeSpec) ([]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeBytes(spec)
}

// UnmarshalHandshakeSpec 解码并校验 JSON/v2 字节切片为 HandshakeSpec（上限 256 KiB）。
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

// MarshalHandshakeReceipt 将 HandshakeReceipt 校验并编码为确定性 JSON/v2 字节切片（<= 256 KiB）。
func MarshalHandshakeReceipt(receipt HandshakeReceipt) ([]byte, error) {
	if err := receipt.Validate(); err != nil {
		return nil, err
	}
	return marshalHandshakeBytes(receipt)
}

// UnmarshalHandshakeReceipt 解码并校验 JSON/v2 字节切片为 HandshakeReceipt（上限 256 KiB，供父进程解析 sys.DetachedSpawnResult.Receipt）。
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

// EncodeHandshakeSpec 将 HandshakeSpec 编码为确定性单行 JSON/v2（带换行符与 256 KiB 上限守护）并写入 w。
func EncodeHandshakeSpec(w io.Writer, spec HandshakeSpec) error {
	raw, err := MarshalHandshakeSpec(spec)
	if err != nil {
		return err
	}
	return writeHandshakeFrame(w, raw)
}

// DecodeHandshakeSpec 从 r 读取单行有界 JSON/v2（上限 256 KiB）并解码校验为 HandshakeSpec。
func DecodeHandshakeSpec(r io.Reader) (HandshakeSpec, error) {
	line, err := readBoundedHandshakeLine(r)
	if err != nil {
		return HandshakeSpec{}, err
	}
	return UnmarshalHandshakeSpec(line)
}

// EncodeHandshakeReceipt 将 HandshakeReceipt 编码为确定性单行 JSON/v2（带换行符与 256 KiB 上限守护）并写入 w。
func EncodeHandshakeReceipt(w io.Writer, receipt HandshakeReceipt) error {
	raw, err := MarshalHandshakeReceipt(receipt)
	if err != nil {
		return err
	}
	return writeHandshakeFrame(w, raw)
}

// DecodeHandshakeReceipt 从 r 读取单行有界 JSON/v2（上限 256 KiB）并解码校验为 HandshakeReceipt。
func DecodeHandshakeReceipt(r io.Reader) (HandshakeReceipt, error) {
	line, err := readBoundedHandshakeLine(r)
	if err != nil {
		return HandshakeReceipt{}, err
	}
	return UnmarshalHandshakeReceipt(line)
}

func writeHandshakeFrame(w io.Writer, raw []byte) error {
	if w == nil {
		return i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeEncode)
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeEncode)
	}
	return nil
}

func readBoundedHandshakeLine(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	lr := io.LimitReader(r, MaxHandshakePayloadBytes+2)
	br := bufio.NewReaderSize(lr, 4096)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeDecode)
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	if len(line) > MaxHandshakePayloadBytes {
		return nil, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakePayloadLimit, i18n.Int("max", MaxHandshakePayloadBytes))
	}
	return line, nil
}

type streamHandshakeTransport struct {
	r      io.Reader
	w      io.Writer
	closer io.Closer
}

// NewStreamHandshakeTransport 将任意读写流适配为 HandshakeTransport。
func NewStreamHandshakeTransport(r io.Reader, w io.Writer, closer io.Closer) HandshakeTransport {
	return &streamHandshakeTransport{r: r, w: w, closer: closer}
}

type payloadHandshakeTransport struct {
	conn PayloadHandshakeConn
}

// NewPayloadHandshakeTransport 将帧级握手连接（如 internal/host/sys.DetachedHandshakeConn）适配为 HandshakeTransport。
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

func (t *streamHandshakeTransport) ReadSpec(ctx context.Context) (HandshakeSpec, error) {
	if ctx != nil && ctx.Err() != nil {
		return HandshakeSpec{}, ctx.Err()
	}
	return DecodeHandshakeSpec(t.r)
}

func (t *streamHandshakeTransport) WriteReceipt(ctx context.Context, receipt HandshakeReceipt) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return EncodeHandshakeReceipt(t.w, receipt)
}

func (t *streamHandshakeTransport) Close() error {
	if t.closer == nil {
		return nil
	}
	return t.closer.Close()
}

// WriteErrorReceipt 向父进程发送结构化失败回执并关闭握手通道，供组合根在引擎初始化失败等早期故障点复用。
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
