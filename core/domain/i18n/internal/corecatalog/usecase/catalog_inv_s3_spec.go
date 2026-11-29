package usecase

// lookupInvS3 返回 ADR-019 S3-T1 资产主机名规范化相关键的规范英文兜底模板。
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
	}
}
