package usecase

// lookupP2CredInvObs 返回 ADR-020 P2-T2（credential / inventory / observability）消息键的规范英文兜底模板。
func lookupP2CredInvObs(id string) string {
	switch id {
	case "uc.credential.vault_maint_unavailable":
		return "usecase/credential: vault maintenance port unavailable"
	case "uc.credential.vault_config_sync_failed":
		return "vault rewrap succeeded but syncing unlock configuration for store {store} failed"
	case "uc.credential.doctor_fix_unavailable":
		return "usecase/credential: doctor fix dependency unavailable"
	case "uc.credential.doctor_fix_tighten":
		return "tighten owner-only permissions on {path}"
	case "uc.credential.doctor_fix_reconcile":
		return "reconcile crashed audit lock files in run directory"
	case "uc.credential.doctor_fix_prune":
		return "prune orphaned vault staging artifacts for store {store}"
	case "uc.credential.doctor_fix_fingerprint":
		return "backfill INV-F1 key fingerprint for identity {identity}"
	case "uc.credential.doctor_fix_ambiguous_key":
		return "multiple distinct private keys found for identity {identity}; skipping automatic fingerprint backfill"
	case "uc.credential.doctor_fix_skipped":
		return "skipped repair {kind} for {subject}"
	case "uc.credential.doctor_fix_failed":
		return "repair {kind} failed for {subject}"
	case "uc.inventory.bundle_ref_mismatch":
		return "node {node} must reference bundle host {host} and identity {identity}"
	case "uc.inventory.remember_requires_cli":
		return "remembering targets requires explicit CLI invocation"
	case "uc.inventory.remember_origin_forbid":
		return "cannot remember target with origin {origin}; only ad-hoc or OpenSSH virtual targets are allowed"
	case "uc.inventory.remember_trust_required":
		return "host key must be verified and trusted before remembering target {target}"
	case "uc.inventory.remember_auth_forbidden":
		return "cannot remember target with password or plaintext authentication"
	case "uc.inventory.challenge_rule_exists":
		return "challenge rule {name} already exists on identity {identity}"
	case "uc.inventory.challenge_rule_invalid":
		return "invalid challenge rule for identity {identity}"
	case "uc.observability.docker_list_failed":
		return "listing remote docker containers failed"
	default:
		return ""
	}
}

func keysP2CredInvObs() []string {
	return []string{
		"uc.credential.vault_maint_unavailable",
		"uc.credential.vault_config_sync_failed",
		"uc.credential.doctor_fix_unavailable",
		"uc.credential.doctor_fix_tighten",
		"uc.credential.doctor_fix_reconcile",
		"uc.credential.doctor_fix_prune",
		"uc.credential.doctor_fix_fingerprint",
		"uc.credential.doctor_fix_ambiguous_key",
		"uc.credential.doctor_fix_skipped",
		"uc.credential.doctor_fix_failed",
		"uc.inventory.bundle_ref_mismatch",
		"uc.inventory.remember_requires_cli",
		"uc.inventory.remember_origin_forbid",
		"uc.inventory.remember_trust_required",
		"uc.inventory.remember_auth_forbidden",
		"uc.inventory.challenge_rule_exists",
		"uc.inventory.challenge_rule_invalid",
		"uc.observability.docker_list_failed",
	}
}
