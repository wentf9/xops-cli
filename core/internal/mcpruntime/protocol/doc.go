// Package protocol 定义 MCP 强类型 JSON-RPC 2.0 报文、工具契约与能力模型。
package protocol

import "errors"

var (
	ErrParseJSON              = errors.New("mcpruntime/protocol: JSON syntax parse failed")
	ErrInvalidJSONRPC         = errors.New("mcpruntime/protocol: invalid JSON-RPC 2.0 message")
	ErrInvalidRequestID       = errors.New("mcpruntime/protocol: invalid JSON-RPC RequestID")
	ErrInvalidMCPMessage      = errors.New("mcpruntime/protocol: invalid MCP protocol payload")
	ErrInvalidSchema          = errors.New("mcpruntime/protocol: invalid built-in tool JSON Schema")
	ErrInvalidParams          = errors.New("mcpruntime/protocol: invalid tool or method parameters")
	ErrToolNotFound           = errors.New("mcpruntime/protocol: unregistered MCP tool")
	ErrOutcomeUnknown         = errors.New("mcpruntime/protocol: remote execution outcome is unknown; automatic retry is forbidden")
	ErrHandleNotFound         = errors.New("mcpruntime/tools: managed handle token not found")
	ErrSandboxNotConfigured   = errors.New("mcpruntime/protocol: required MCP sandbox directory is not configured")
	ErrElicitationInvalid     = errors.New("mcpruntime/protocol: invalid MCP elicitation request or response payload")
	ErrBatchForbidden         = errors.New("mcpruntime/protocol: JSON-RPC batch arrays are forbidden")
	ErrDuplicateRequestID     = errors.New("mcpruntime/protocol: duplicate in-flight JSON-RPC request ID")
	ErrNotInitialized         = errors.New("mcpruntime/protocol: session must complete initialize handshake first")
	ErrReinitForbidden        = errors.New("mcpruntime/protocol: session is already initialized; re-initialization is forbidden")
	ErrServerBusy             = errors.New("mcpruntime: server reached maximum concurrent requests; retry later")
	ErrElicitationUnsupported = errors.New("mcpruntime: client does not support interactive MCP elicitation")
	ErrResponseUnknown        = errors.New("mcpruntime: JSON-RPC response does not match any pending server request in this session")
)
