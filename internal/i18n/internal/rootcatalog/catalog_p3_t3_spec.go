package rootcatalog

// 本文件收录 ADR-020 Phase P3-T3 新增的 CLI/交互错误兜底模板、错误键与纯展示键清单。
func lookupP3T3(id string) string {
	switch id {
	case "cli.err.remember.alias_requires_remember":
		return "--alias requires --remember"
	case "cli.err.remember.conflict_flag":
		return "--remember cannot be combined with {flag}"
	case "cli.err.remember.scp_mode_conflict":
		return "--remember is only supported for single-target scp upload or download"
	case "cli.err.hosts.probe_target_conflict":
		return "hosts probe cannot combine positional target with batch selectors (--all/--nodes/--tags)"
	case "cli.err.hosts.probe_missing_target":
		return "hosts probe requires a target or batch selector (--all/--nodes/--tags)"
	case "cli.err.hosts.probe_save_priv_profile_conflict":
		return "cannot save probed privilege {probed} for node {node}: conflicts with inherited privilege {inherited} (password ref {ref}) from profile {profile}; update the profile or configure node privilege and password ref explicitly"
	case "cli.err.hosts.verify_update_conflict":
		return "--verify is only supported for add-node/create-node"
	case "cli.err.hosts.bundle_incomplete":
		return "inline bundle creation requires both --address and --user"
	case "cli.err.hosts.update_shared_ref_conflict":
		return "cannot inline-update shared {kind} {id} used by other nodes; specify --host/--identity or use update-{kind}"
	case "cli.err.hosts.new_id_sync_conflict":
		return "--new-id and --sync-id are mutually exclusive"
	case "cli.err.hosts.rename_flag_update_only":
		return "{flag} is only supported for update-node"
	case "cli.err.vault.rewrap_kdf_incomplete":
		return "--kdf-time, --kdf-memory, and --kdf-threads must all be specified together"
	case "cli.err.vault.rewrap_kdf_mode_conflict":
		return "--kdf-* parameters are only valid with --mode passphrase"
	case "cli.err.vault.rewrap_keyfile_mode_conflict":
		return "--key-file is only valid with --mode key_file"
	case "cli.err.vault.identity_arg_conflict":
		return "cannot specify both positional identity and --id/--identity-id"
	case "cli.err.doctor.fix_flag_requires_fix":
		return "{flag} requires --fix"
	case "cli.err.doctor.fix_requires_confirm":
		return "doctor --fix modifies local state; pass --yes to confirm or --dry-run to preview"
	case "cli.err.exec.batch_priv_timeout_unsupported":
		return "--privilege-timeout is not supported in batch exec mode; use --timeout instead"
	case "interact.vault.rewrap_cur_title":
		return "Vault Rewrap (Current Passphrase)"
	case "interact.vault.rewrap_cur_prompt":
		return "Enter current vault master passphrase"
	case "interact.vault.rewrap_new_title":
		return "Vault Rewrap (New Passphrase)"
	case "interact.vault.rewrap_new_prompt":
		return "Enter new vault master passphrase"
	case "interact.vault.reencrypt_title":
		return "Vault Reencrypt"
	case "interact.vault.reencrypt_prompt":
		return "Enter vault master passphrase to authorize DEK rotation"
	case "interact.vault.enroll_totp_title":
		return "Enroll TOTP Secret"
	case "interact.vault.enroll_totp_prompt":
		return "Enter RFC 4648 Base32 TOTP secret seed"
	default:
		return ""
	}
}

func errorKeysP3T3() []string {
	return []string{
		"cli.err.remember.alias_requires_remember",
		"cli.err.remember.conflict_flag",
		"cli.err.remember.scp_mode_conflict",
		"cli.err.hosts.probe_target_conflict",
		"cli.err.hosts.probe_missing_target",
		"cli.err.hosts.probe_save_priv_profile_conflict",
		"cli.err.hosts.verify_update_conflict",
		"cli.err.hosts.bundle_incomplete",
		"cli.err.hosts.update_shared_ref_conflict",
		"cli.err.hosts.new_id_sync_conflict",
		"cli.err.hosts.rename_flag_update_only",
		"cli.err.vault.rewrap_kdf_incomplete",
		"cli.err.vault.rewrap_kdf_mode_conflict",
		"cli.err.vault.rewrap_keyfile_mode_conflict",
		"cli.err.vault.identity_arg_conflict",
		"cli.err.doctor.fix_flag_requires_fix",
		"cli.err.doctor.fix_requires_confirm",
		"cli.err.exec.batch_priv_timeout_unsupported",
		"interact.vault.rewrap_cur_title",
		"interact.vault.rewrap_cur_prompt",
		"interact.vault.rewrap_new_title",
		"interact.vault.rewrap_new_prompt",
		"interact.vault.reencrypt_title",
		"interact.vault.reencrypt_prompt",
		"interact.vault.enroll_totp_title",
		"interact.vault.enroll_totp_prompt",
	}
}

func displayKeysP3T3() []string {
	return []string{
		"cli.remember.saved",
		"cli.hosts.probe_summary",
		"cli.hosts.probe_ok",
		"cli.hosts.probe_ok_priv",
		"cli.hosts.probe_fail",
		"cli.hosts.verify_enrolled",
		"cli.hosts.rename_ok",
		"cli.hosts.sync_rename_line",
		"cli.hosts.policy_drift_warn",
		"cli.hosts.stale_id_warn",
		"cli.vault.inspect_summary",
		"cli.vault.inspect_kdf",
		"cli.vault.rewrap_ok",
		"cli.vault.reencrypt_ok",
		"cli.vault.clone_ok",
		"cli.vault.restore_ok",
		"cli.vault.prune_ok",
		"cli.vault.enroll_totp_ok",
		"cli.vault.enroll_challenge_ok",
		"cli.doctor.fix_summary",
		"cli.doctor.fix_action_line",
		"cli.doctor.fix_action_line_nosub",
	}
}
