package usecase

// lookupInvS3 返回资产目标歧义解析、重命名级联、Profile/AdHocRule 与声明式同步相关键的规范英文兜底模板。
func lookupInvS3(id string) string {
	switch id {
	case "uc.inventory.ambiguous_target":
		return "usecase/inventory: ambiguous target specification"
	case "uc.inventory.ambiguous_target_detail":
		return "target {target} matches multiple managed nodes ({nodes}); specify an explicit node ID or alias"
	case "uc.inventory.rename_same_id":
		return "new node ID {id} must differ from old node ID"
	case "uc.inventory.rename_pending_conflict":
		return "node {node} has an active pending enrollment lease and cannot be renamed or deleted"
	case "uc.inventory.rename_policy_drift":
		return "renaming node {old} to {new} weakens guardrail node_overrides protection"
	case "uc.inventory.stale_node_id_hint":
		return "node {node} ID no longer matches target {endpoint}; consider renaming to {suggested}"
	case "uc.inventory.profile_not_found":
		return "profile {profile} not found"
	case "uc.inventory.adhoc_profile_missing":
		return "adhoc_rule {rule} matched host {host} but profile {profile} does not exist"
	case "uc.inventory.adhoc_rule_profile_protected":
		return "profile {profile} is referenced by read-only adhoc_rules and cannot be modified in strict agent mode"
	case "uc.inventory.sync_prune_forbidden":
		return "import sync mode prune is forbidden in strict agent or MCP mode"
	case "uc.inventory.import_file_forbidden":
		return "file-based import with follow_includes is forbidden in strict agent or MCP mode"
	case "uc.inventory.sync_scope_required":
		return "sync_source scope is required for import mode {mode}"
	default:
		return ""
	}
}

func keysInvS3() []string {
	return []string{
		"uc.inventory.ambiguous_target",
		"uc.inventory.ambiguous_target_detail",
		"uc.inventory.rename_same_id",
		"uc.inventory.rename_pending_conflict",
		"uc.inventory.rename_policy_drift",
		"uc.inventory.stale_node_id_hint",
		"uc.inventory.profile_not_found",
		"uc.inventory.adhoc_profile_missing",
		"uc.inventory.adhoc_rule_profile_protected",
		"uc.inventory.sync_prune_forbidden",
		"uc.inventory.import_file_forbidden",
		"uc.inventory.sync_scope_required",
	}
}
