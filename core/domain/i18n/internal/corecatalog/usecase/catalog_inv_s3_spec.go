package usecase

// lookupInvS3 返回资产主机名规范化与目标歧义解析相关键的规范英文兜底模板。
func lookupInvS3(id string) string {
	switch id {
	case "uc.inventory.canonicalize_failed":
		return "usecase/inventory: hostname canonicalization failed"
	case "uc.inventory.canon_cname_cycle":
		return "CNAME cycle detected while canonicalizing {host} at {target}"
	case "uc.inventory.canon_cname_hops":
		return "CNAME chain for {host} exceeded maximum {limit} hops"
	case "uc.inventory.canon_budget_exceeded":
		return "DNS canonicalization budget exceeded for {host}"
	case "uc.inventory.canon_lookup_failed":
		return "could not canonicalize host {host} under configured domains or CNAME rules"
	case "uc.inventory.canon_invalid_target":
		return "DNS canonicalization returned invalid hostname {target} for {host}"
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
	default:
		return ""
	}
}

func keysInvS3() []string {
	return []string{
		"uc.inventory.canonicalize_failed",
		"uc.inventory.canon_cname_cycle",
		"uc.inventory.canon_cname_hops",
		"uc.inventory.canon_budget_exceeded",
		"uc.inventory.canon_lookup_failed",
		"uc.inventory.canon_invalid_target",
		"uc.inventory.ambiguous_target",
		"uc.inventory.ambiguous_target_detail",
		"uc.inventory.rename_same_id",
		"uc.inventory.rename_pending_conflict",
		"uc.inventory.rename_policy_drift",
		"uc.inventory.stale_node_id_hint",
	}
}
