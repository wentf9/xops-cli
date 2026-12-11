package toolschemas

const Nodes = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "Inventory op",
      "enum": [
        "list_hosts", "get_host", "create_host", "update_host", "delete_host",
        "list_identities", "get_identity", "create_identity", "update_identity", "delete_identity", "set_default_identity",
        "list_profiles", "get_profile", "create_profile", "update_profile", "upsert_profile", "delete_profile",
        "list_nodes", "get_node", "create_node", "update_node", "rename_node", "delete_node",
        "resolve", "validate_dag", "doctor",
        "list_import_formats", "plan_import", "apply_import"
      ]
    },
    "id": {"type": "string", "description": "ID/alias (get/delete)"},
    "tag": {"type": "string", "description": "Tag filter (list_nodes)"},
    "query": {"type": "string", "description": "Filter ID/alias/host/endpoint/desc (list_nodes)"},
    "include_resolved": {"type": "boolean", "description": "Resolved endpoint/user on list_nodes (default false)"},
    "identity_id": {"type": "string", "description": "IdentityID (excl clear)"},
    "clear": {"type": "boolean", "description": "Clear default (excl identity_id)"},
    "old_id": {"type": "string", "description": "Old NodeID/alias (rename)"},
    "new_id": {"type": "string", "description": "New NodeID (rename)"},
    "keep_old_id_as_alias": {"type": "boolean", "description": "Keep old_id alias (rename)"},
    "cascade_refs": {"type": "boolean", "description": "Rewrite refs (def true rename, false update)"},
    "sync_derived_node_ids": {"type": "boolean", "description": "Sync derived IDs (update_host/identity)"},
    "target": {"type": "string", "description": "ID/alias/endpoint (resolve)"},
    "host": {"type": "object", "description": "Host {id,endpoint,aliases?,tags?,description?}"},
    "identity": {"type": "object", "description": "Identity {id,user,auth:{kind:password|private_key|agent|keyboard_interactive|composite,...},tags?,description?}"},
    "profile": {"type": "object", "description": "Profile {id,identity?,proxy?,options?,execution?,privilege?,privilege_password_ref?,tags?,description?}"},
    "node": {"type": "object", "description": "Node {id,host,origin:{kind:managed},identity?,profiles?,aliases?,tags?,proxy?,execution?,options?,privilege?,privilege_password_ref?,description?}"},
    "expected_revision": {"type": "string", "description": "CAS revision"},
    "gc_unreferenced_old_secrets": {"type": "boolean", "description": "GC old unused secrets (update/upsert)"},
    "delete_unused_secrets": {"type": "boolean", "description": "Delete unused secrets (delete)"},
    "require_secrets_unreferenced": {"type": "boolean", "description": "Abort delete if secrets in use"},
    "check_vault_secrets": {"type": "boolean", "description": "Check vault secrets (doctor)"},
    "check_private_keys": {"type": "boolean", "description": "Check keys (doctor; sandbox: key_signer_unavailable)"},
    "format": {"type": "string", "description": "Format (list_import_formats; import)"},
    "source_name": {"type": "string", "description": "Source label"},
    "content": {"type": "string", "description": "In-memory stream (no host FS)"},
    "bundle": {"type": "object", "description": "ImportBundle {source_format,hosts?,identities?,nodes?,warnings?}"},
    "sync_mode": {
      "type": "string",
      "enum": ["add_only", "upsert"],
      "description": "Sync mode (def add_only; upsert needs sync_source)"
    },
    "sync_source": {"type": "string", "description": "Sync scope key (upsert)"},
    "merge_policy": {
      "type": "string",
      "enum": ["preserve_manual", "sync_native_metadata"],
      "description": "Metadata merge policy"
    },
    "dry_run": {"type": "boolean", "description": "Preview import"},
    "scope_summary": {"type": "string", "description": "Audit scope note"},
    ` + sharedRiskSchemaFrag + `
  }
}`
