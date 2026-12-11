package wirecodec

import (
	"encoding/base64"
	"fmt"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

const (
	MinPTYWaitMS          = 1
	MaxPTYWaitMS          = 30000
	MaxPTYIdleMS          = 5000
	DefaultPTYWriteIdleMS = 100
)

func StripANSI(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{PreserveNewlines: true})
}

func ValidatePTYWaitMS(opt algebraic.Option[int]) (int, bool, error) {
	ms, ok := opt.Get()
	if !ok {
		return 0, false, nil
	}
	if ms < MinPTYWaitMS || ms > MaxPTYWaitMS {
		return 0, false, fmt.Errorf("%w: wait_ms value %d is out of range [%d, %d]", protocol.ErrInvalidParams, ms, MinPTYWaitMS, MaxPTYWaitMS)
	}
	return ms, true, nil
}

func ValidatePTYIdleMS(idleOpt algebraic.Option[int], hasWaitMS bool, defaultForWrite bool, waitMS int) (int, error) {
	ms, ok := idleOpt.Get()
	if !ok {
		if defaultForWrite && hasWaitMS {
			return min(DefaultPTYWriteIdleMS, waitMS), nil
		}
		return 0, nil
	}
	if !hasWaitMS {
		return 0, fmt.Errorf("%w: wait_ms is required", protocol.ErrInvalidParams)
	}
	if ms < 0 || ms > MaxPTYIdleMS {
		return 0, fmt.Errorf("%w: idle_ms value %d is out of range [%d, %d]", protocol.ErrInvalidParams, ms, 0, MaxPTYIdleMS)
	}
	return ms, nil
}

type ptyReadResponseDTO struct {
	Data         string                   `json:"data"`
	DataB64      algebraic.Option[string] `json:"data_b64,omitzero"`
	IsUTF8       bool                     `json:"is_utf8"`
	Encoding     string                   `json:"encoding,omitzero"`
	Lossy        bool                     `json:"lossy,omitzero"`
	EOF          bool                     `json:"eof"`
	TimedOut     bool                     `json:"timed_out,omitzero"`
	DroppedBytes uint64                   `json:"dropped_bytes"`
}

func buildPTYReadDTO(raw []byte, eof bool, dropped uint64, stripANSI, includeB64 bool) ptyReadResponseDTO {
	dec := DecodeWirePrefix(raw)
	text := dec.Text
	if stripANSI {
		text = StripANSI(text)
	}
	isUTF8 := utf8.Valid(raw)
	var dataB64 algebraic.Option[string]
	if !isUTF8 || includeB64 {
		dataB64 = algebraic.Some(base64.StdEncoding.EncodeToString(raw))
	}
	return ptyReadResponseDTO{
		Data:         text,
		DataB64:      dataB64,
		IsUTF8:       isUTF8,
		Encoding:     dec.Encoding,
		Lossy:        dec.Lossy,
		EOF:          eof,
		DroppedBytes: dropped,
	}
}

func EncodePTYReadResult(raw []byte, eof bool, dropped uint64, stripANSI, includeB64 bool) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(buildPTYReadDTO(raw, eof, dropped, stripANSI, includeB64))
}

func EncodePTYReadTimeoutResult() (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(ptyReadResponseDTO{
		Data:         "",
		IsUTF8:       true,
		EOF:          false,
		TimedOut:     true,
		DroppedBytes: 0,
	})
}
