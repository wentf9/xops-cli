package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	"slices"
)

const (
	LatestProtocolVersion   = "2025-11-25"
	ProtocolVersion20250618 = "2025-06-18"
	ProtocolVersion20250326 = "2025-03-26"
	LegacyProtocolVersion   = "2024-11-05"

	MethodInitialize        = "initialize"
	MethodInitializedNote   = "notifications/initialized"
	MethodCancelledNote     = "notifications/cancelled"
	MethodPing              = "ping"
	MethodToolsList         = "tools/list"
	MethodToolsCall         = "tools/call"
	MethodElicitationCreate = "elicitation/create"
)

func SupportedProtocolVersions() []string {
	return []string{
		LatestProtocolVersion,
		ProtocolVersion20250618,
		ProtocolVersion20250326,
		LegacyProtocolVersion,
	}
}

func IsSupportedProtocolVersion(ver string) bool {
	return slices.Contains(SupportedProtocolVersions(), ver)
}

func SupportsElicitationProtocolVersion(ver string) bool {
	return ver == LatestProtocolVersion || ver == ProtocolVersion20250618
}

func NegotiateProtocolVersion(requested string) string {
	if IsSupportedProtocolVersion(requested) {
		return requested
	}
	return LatestProtocolVersion
}

type RequestMeta = map[string]jsontext.Value

func IsOptionalJSONObject(raw jsontext.Value) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '{'
}

type ImplementationInfo struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitzero"`
	Version     string           `json:"version"`
	Description string           `json:"description,omitzero"`
	WebsiteURL  string           `json:"websiteUrl,omitzero"`
	Icons       []jsontext.Value `json:"icons,omitzero"`
}

type InitializeParams struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    jsontext.Value     `json:"capabilities,omitzero"`
	ClientInfo      ImplementationInfo `json:"clientInfo"`
	Meta            RequestMeta        `json:"_meta,omitzero"`
}

type ToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type ServerCapabilities struct {
	Tools *ToolsCapability `json:"tools,omitzero"`
}

type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ImplementationInfo `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitzero"`
	Meta            RequestMeta        `json:"_meta,omitzero"`
}

type PingParams struct {
	Meta RequestMeta `json:"_meta,omitzero"`
}

type ToolDescriptor struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema jsontext.Value `json:"inputSchema"`
}

type ListToolsParams struct {
	Cursor string      `json:"cursor,omitzero"`
	Meta   RequestMeta `json:"_meta,omitzero"`
}

type ListToolsResult struct {
	Tools      []ToolDescriptor `json:"tools"`
	NextCursor string           `json:"nextCursor,omitzero"`
	Meta       RequestMeta      `json:"_meta,omitzero"`
}

type CallToolParams struct {
	Name      string         `json:"name"`
	Arguments jsontext.Value `json:"arguments,omitzero"`
	Meta      RequestMeta    `json:"_meta,omitzero"`
}

type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitzero"`
	Data     string `json:"data,omitzero"`
	MIMEType string `json:"mimeType,omitzero"`
}

func NewTextContent(text string) ContentBlock {
	return ContentBlock{Type: "text", Text: text}
}

func NewImageContent(mimeType, base64Data string) ContentBlock {
	return ContentBlock{Type: "image", MIMEType: mimeType, Data: base64Data}
}

type CallToolResult struct {
	Content           []ContentBlock `json:"content"`
	StructuredContent jsontext.Value `json:"structuredContent,omitzero"`
	IsError           bool           `json:"isError,omitzero"`
	Meta              RequestMeta    `json:"_meta,omitzero"`
}

type ToolErrorPayload struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	Uncertain bool   `json:"uncertain,omitzero"`
	Halted    bool   `json:"halted,omitzero"`
}

type EmptyResult struct{}
