// Package toolschemas 定义 MCP 判别式工具的静态 JSON Schema 片段。
package toolschemas

const sharedRiskSchemaFrag = `"risk": {
  "type": "string",
  "enum": ["safe", "moderate", "dangerous"],
  "description": "Risk floor"
}`

const sharedExpectedAnchorFrag = `"expected_anchor": {
  "type": "object",
  "description": "FSTAT anchor {file_type,has_dev_ino?,dev?,ino?} (excl no_clobber)"
}`

const sharedHandleFrag = `"handle": {
  "type": "object",
  "description": "ManagedHandle (alt handle_token)"
}`

const sharedTargetSelectorObj = `{
  "type": "object",
  "additionalProperties": false,
  "description": "Node selector",
  "properties": {
    "all": {"type": "boolean", "description": "All nodes"},
    "nodes": {"type": "array", "items": {"type": "string"}, "description": "Include nodes"},
    "tags": {"type": "array", "items": {"type": "string"}, "description": "Include tags"},
    "exclude_nodes": {"type": "array", "items": {"type": "string"}, "description": "Exclude nodes"},
    "exclude_tags": {"type": "array", "items": {"type": "string"}, "description": "Exclude tags"}
  }
}`
