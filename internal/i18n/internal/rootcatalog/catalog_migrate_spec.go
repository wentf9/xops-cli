package rootcatalog

// 本文件收录独立迁移工具 xops-migrate（legacyschema / legacyvault / transform / apply / wizard / cmd）
// 的规范英文兜底模板、错误/诊断键与纯帮助/交互展示键清单。
func lookupMigrate(id string) string {
	switch id {
	case "migrate.schema.v1_unsupported":
		return "legacy schema v1 configuration is not supported for direct migration; upgrade to legacy schema v2 with the older xops release (xops credential migrate) before running xops-migrate"
	case "migrate.schema.v1_artifact_detected":
		return "detected legacy schema v1 artifact {artifact} in {dir}; upgrade to legacy schema v2 with the older xops release before running xops-migrate"
	case "migrate.schema.v1_missing_version":
		return "configuration omits schema_version (treated as legacy schema v1); upgrade to legacy schema v2 with the older xops release before running xops-migrate"
	case "migrate.schema.unsupported_version":
		return "unsupported legacy configuration schema version"
	case "migrate.schema.unsupported_version_detail":
		return "unsupported legacy schema_version {version}; only legacy schema_version 2 is supported by xops-migrate"
	case "migrate.schema.invalid_config":
		return "legacy configuration is invalid"
	case "migrate.schema.invalid_playbook":
		return "legacy playbook is invalid"
	case "migrate.schema.empty_input":
		return "legacy YAML input is empty"
	case "migrate.schema.yaml_decode_failed":
		return "failed to decode legacy YAML document"
	case "migrate.schema.multiple_docs":
		return "legacy YAML input must contain a single document"
	case "migrate.schema.root_must_be_mapping":
		return "legacy YAML root node must be a mapping"
	case "migrate.schema.duplicate_key":
		return "duplicate YAML key {key} in {section}"
	case "migrate.schema.alias_forbidden":
		return "YAML anchors and aliases are not permitted in {section}"
	case "migrate.schema.plaintext_forbidden":
		return "forbidden plaintext secret field {field} in {section}; migrate credentials to legacy schema v2 first"
	case "migrate.schema.unknown_field":
		return "unknown field {field} in {section}"
	case "migrate.schema.invalid_field":
		return "invalid value for field {field} in {section}"
	case "migrate.schema.invalid_field_value":
		return "invalid value {value} for field {field} in {section}"
	case "migrate.schema.invalid_duration":
		return "invalid duration {value} for field {field} in {section}"
	case "migrate.schema.invalid_ssh_option":
		return "invalid ssh_options entry {option} in {section}"
	case "migrate.schema.duplicate_ssh_option":
		return "duplicate ssh_options key {option} in {section}"
	case "migrate.schema.invalid_port":
		return "invalid port {port} for host {host}"
	case "migrate.schema.invalid_playbook_version":
		return "playbook declares unsupported version {version}; only unversioned or v1 legacy playbooks are accepted"
	case "migrate.schema.playbook_no_steps":
		return "legacy playbook must contain at least one step"
	case "migrate.schema.playbook_no_targets":
		return "legacy playbook targets must specify at least one of tags, nodes, or hosts"
	case "migrate.schema.playbook_step_action":
		return "legacy playbook step {index} ({step}) must specify exactly one of shell, script, copy, ensure, or template"
	case "migrate.schema.detect_failed":
		return "failed to inspect directory {dir} for legacy schema v1 artifacts"
	case "migrate.schema.symlink_rejected":
		return "refused symlink or non-regular legacy artifact {artifact} in {dir}"
	case "migrate.schema.nil_context":
		return "migration context must not be nil"
	case "migrate.schema.nil_fs":
		return "scoped filesystem dependency must not be nil"
	case "migrate.vault.corrupt":
		return "legacy credential vault is corrupt or unreadable"
	case "migrate.vault.magic_mismatch":
		return "legacy vault file {file} has unexpected header magic"
	case "migrate.vault.meta_hash_mismatch":
		return "legacy vault CURRENT MetaHash does not match vault.meta digest"
	case "migrate.vault.store_id_mismatch":
		return "legacy vault StoreID {got} does not match expected store {want}"
	case "migrate.vault.unsupported_wrap":
		return "unsupported legacy vault key wrap mode {mode}"
	case "migrate.vault.decrypt_failed":
		return "failed to decrypt legacy vault store {store}"
	case "migrate.vault.item_decrypt_failed":
		return "failed to decrypt legacy vault item {store}/{item}"
	case "migrate.vault.item_not_found":
		return "legacy credential item {store}/{item} was not found"
	case "migrate.vault.expired_skipped":
		return "skipped expired legacy credential {store}/{item} (expired at {expired_at}; pass --include-expired to migrate)"
	case "migrate.vault.passphrase_required":
		return "master passphrase is required to unlock legacy offline vault store {store}"
	case "migrate.vault.key_file_failed":
		return "failed to read verified legacy key file for store {store}"
	case "migrate.vault.keychain_read_failed":
		return "failed to read legacy OS keychain item {store}/{item}"
	case "migrate.vault.macos_cdhash_denied":
		return "macOS Keychain denied non-interactive access to {store}/{item} (OSStatus {status}, likely binary signature/CDHash ACL mismatch); authorize xops in Keychain Access or migrate to offline_aead"
	case "migrate.vault.external_denied":
		return "reading legacy external store {store} ({kind}) requires explicit opt-in"
	case "migrate.vault.external_read_failed":
		return "failed to read secret {store}/{item} from legacy {kind} store"
	case "migrate.vault.key_fingerprint_failed":
		return "failed to derive SSH public key fingerprint for identity {identity}"
	case "migrate.vault.symlink_rejected":
		return "refused symlink or unexpected file type at {path} inside legacy vault"
	case "migrate.transform.failed":
		return "legacy configuration transformation failed"
	case "migrate.transform.blocking_issues":
		return "migration blocked by {count} unresolved incompatibility issue(s)"
	case "migrate.transform.guardrail_disabled":
		return "guardrail.disabled=true is removed in v2 and will be tightened to enabled"
	case "migrate.transform.guardrail_fallback":
		return "guardrail.no_elicit_fallback={value} is removed in v2 and will be tightened to fail-closed challenge/deny"
	case "migrate.transform.legacy_store_rehome":
		return "legacy store {store} (type {kind}) is not natively supported in v2; rehome secrets or convert to external_helper v2"
	case "migrate.transform.missing_fingerprint":
		return "identity {identity} has passphrase_ref without key_fingerprint and local derivation failed; provide fingerprint or strip passphrase_ref"
	case "migrate.transform.id_remapped":
		return "{kind} identifier {old_id} is not valid in v2 ASCII charset and will be remapped to {new_id}"
	case "migrate.transform.secret_ref_remapped":
		return "credential reference {old_ref} will be remapped to {new_ref}"
	case "migrate.transform.playbook_template":
		return "playbook step {index} ({step}) field {field} contains legacy template syntax; v2 only renders template step source files"
	case "migrate.transform.playbook_sudo_copy":
		return "playbook step {index} ({step}) uses sudo with {kind}; v2 SFTP copy/template does not support sudo"
	case "migrate.transform.playbook_hosts_need_config":
		return "playbook uses targets.hosts which requires --config to expand into v2 node IDs"
	case "migrate.transform.playbook_host_unmatched":
		return "playbook targets.hosts entry {host} matched no managed nodes in config"
	case "migrate.transform.ignored_cache_ttl":
		return "store {store} cache_ttl={value} is ignored in v2 to preserve zero-resident-plaintext security"
	case "migrate.transform.ignored_mcp_field":
		return "legacy mcp setting {field} is ignored in v2"
	case "migrate.transform.ignored_unknown_field":
		return "unknown legacy field {field} in {section} will not be carried over to v2"
	case "migrate.transform.ignored_audit_log":
		return "legacy guardrail.audit_log={path} is kept in place and omitted in v2 to keep the new audit hash chain isolated"
	case "migrate.transform.ignored_canonicalize":
		return "legacy ssh_options {option} in {section} is ignored in v2; configure top-level dns.search_domains instead"
	case "migrate.transform.fingerprint_derived":
		return "derived key_fingerprint {fingerprint} for identity {identity} from {source}"
	case "migrate.transform.invalid_ref":
		return "entity {entity} references undefined {kind} {target}"
	case "migrate.transform.ambiguous_ref":
		return "entity {entity} references ambiguous {kind} {target} shared by multiple legacy definitions"
	case "migrate.apply.failed":
		return "migration apply failed"
	case "migrate.apply.target_exists":
		return "target {path} already exists; pass --overwrite or specify --target-dir to avoid overwriting existing v2 state"
	case "migrate.apply.phase1_failed":
		return "phase 1 credential migration failed for {store}/{item}; target config.yaml was not written"
	case "migrate.apply.verify_mismatch":
		return "read-back verification mismatch after writing credential {store}/{item}"
	case "migrate.apply.phase2_failed":
		return "phase 2 configuration write failed for {path}"
	case "migrate.apply.key_file_gen_failed":
		return "failed to generate new v2 vault key file {path}"
	case "migrate.apply.known_hosts_failed":
		return "failed to copy legacy known_hosts to {path}"
	case "migrate.apply.dry_load_failed":
		return "post-write engine dry-load self-check failed"
	case "migrate.apply.dry_load_secret_missing":
		return "post-write dry-load self-check could not verify secret {store}/{item}"
	case "migrate.apply.macos_verify_only":
		return "macOS Keychain slot {store}/{item} is shared with v2; verified read-only without overwriting"
	case "migrate.apply.rollback_failed":
		return "automatic rollback after migration failure was incomplete; inspect {path} for remaining config files or .xops-migrate-bak-* backups"
	case "migrate.wizard.non_interactive_blocked":
		return "non-interactive migration blocked by unresolved incompatibilities; re-run interactively in a TTY or pass explicit flags (--allow-lossy, --rehome-legacy-stores, --keep-helpers-as-v2)"
	case "migrate.wizard.canceled":
		return "migration canceled by user"
	case "migrate.wizard.legacy_env_hint":
		return "detected legacy environment variable {env}; v2 uses XOPS_HOME instead"
	case "migrate.wizard.invalid_choice":
		return "invalid selection {value}; please choose one of {allowed}"
	case "migrate.wizard.prompt_passphrase":
		return "Enter master passphrase to unlock legacy offline vault store {store}: "
	case "migrate.wizard.prompt_new_passphrase":
		return "Enter master passphrase for new v2 offline vault store {store}: "
	case "migrate.wizard.confirm_new_passphrase":
		return "Confirm master passphrase for new v2 offline vault store {store}: "
	case "migrate.wizard.passphrase_mismatch":
		return "master passphrase confirmation does not match"
	case "migrate.cli.err.usage":
		return "xops-migrate: invalid command-line arguments"
	case "migrate.cli.err.unknown_command":
		return "unknown command {cmd} (run 'xops-migrate --help' for usage)"
	case "migrate.cli.err.unknown_flag":
		return "unknown flag {flag}"
	case "migrate.cli.err.missing_flag_value":
		return "flag {flag} requires a value"
	case "migrate.cli.err.missing_input":
		return "missing required input path for {cmd}"
	case "migrate.cli.err.source_not_found":
		return "legacy configuration file not found at {path}"
	case "migrate.cli.err.invalid_flag_value":
		return "invalid value {value} for flag {flag}"
	case "migrate.cli.err.mutually_exclusive":
		return "flags {flag_a} and {flag_b} cannot be specified together"
	case "migrate.cli.err.io_too_large":
		return "input file {path} exceeds maximum allowed size of {max} bytes"
	default:
		return ""
	}
}

func errorKeysMigrate() []string {
	return []string{
		"migrate.schema.v1_unsupported",
		"migrate.schema.v1_artifact_detected",
		"migrate.schema.v1_missing_version",
		"migrate.schema.unsupported_version",
		"migrate.schema.unsupported_version_detail",
		"migrate.schema.invalid_config",
		"migrate.schema.invalid_playbook",
		"migrate.schema.empty_input",
		"migrate.schema.yaml_decode_failed",
		"migrate.schema.multiple_docs",
		"migrate.schema.root_must_be_mapping",
		"migrate.schema.duplicate_key",
		"migrate.schema.alias_forbidden",
		"migrate.schema.plaintext_forbidden",
		"migrate.schema.unknown_field",
		"migrate.schema.invalid_field",
		"migrate.schema.invalid_field_value",
		"migrate.schema.invalid_duration",
		"migrate.schema.invalid_ssh_option",
		"migrate.schema.duplicate_ssh_option",
		"migrate.schema.invalid_port",
		"migrate.schema.invalid_playbook_version",
		"migrate.schema.playbook_no_steps",
		"migrate.schema.playbook_no_targets",
		"migrate.schema.playbook_step_action",
		"migrate.schema.detect_failed",
		"migrate.schema.symlink_rejected",
		"migrate.schema.nil_context",
		"migrate.schema.nil_fs",
		"migrate.vault.corrupt",
		"migrate.vault.magic_mismatch",
		"migrate.vault.meta_hash_mismatch",
		"migrate.vault.store_id_mismatch",
		"migrate.vault.unsupported_wrap",
		"migrate.vault.decrypt_failed",
		"migrate.vault.item_decrypt_failed",
		"migrate.vault.item_not_found",
		"migrate.vault.expired_skipped",
		"migrate.vault.passphrase_required",
		"migrate.vault.key_file_failed",
		"migrate.vault.keychain_read_failed",
		"migrate.vault.macos_cdhash_denied",
		"migrate.vault.external_denied",
		"migrate.vault.external_read_failed",
		"migrate.vault.key_fingerprint_failed",
		"migrate.vault.symlink_rejected",
		"migrate.transform.failed",
		"migrate.transform.blocking_issues",
		"migrate.transform.guardrail_disabled",
		"migrate.transform.guardrail_fallback",
		"migrate.transform.legacy_store_rehome",
		"migrate.transform.missing_fingerprint",
		"migrate.transform.id_remapped",
		"migrate.transform.secret_ref_remapped",
		"migrate.transform.playbook_template",
		"migrate.transform.playbook_sudo_copy",
		"migrate.transform.playbook_hosts_need_config",
		"migrate.transform.playbook_host_unmatched",
		"migrate.transform.ignored_cache_ttl",
		"migrate.transform.ignored_mcp_field",
		"migrate.transform.ignored_unknown_field",
		"migrate.transform.ignored_audit_log",
		"migrate.transform.ignored_canonicalize",
		"migrate.transform.fingerprint_derived",
		"migrate.transform.invalid_ref",
		"migrate.transform.ambiguous_ref",
		"migrate.apply.failed",
		"migrate.apply.target_exists",
		"migrate.apply.phase1_failed",
		"migrate.apply.verify_mismatch",
		"migrate.apply.phase2_failed",
		"migrate.apply.key_file_gen_failed",
		"migrate.apply.known_hosts_failed",
		"migrate.apply.dry_load_failed",
		"migrate.apply.dry_load_secret_missing",
		"migrate.apply.macos_verify_only",
		"migrate.apply.rollback_failed",
		"migrate.wizard.non_interactive_blocked",
		"migrate.wizard.canceled",
		"migrate.wizard.legacy_env_hint",
		"migrate.wizard.invalid_choice",
		"migrate.wizard.prompt_passphrase",
		"migrate.wizard.prompt_new_passphrase",
		"migrate.wizard.confirm_new_passphrase",
		"migrate.wizard.passphrase_mismatch",
		"migrate.cli.err.usage",
		"migrate.cli.err.unknown_command",
		"migrate.cli.err.unknown_flag",
		"migrate.cli.err.missing_flag_value",
		"migrate.cli.err.missing_input",
		"migrate.cli.err.source_not_found",
		"migrate.cli.err.invalid_flag_value",
		"migrate.cli.err.mutually_exclusive",
		"migrate.cli.err.io_too_large",
	}
}

func displayKeysMigrate() []string {
	return []string{
		"migrate.wizard.banner",
		"migrate.wizard.overwrite_warn",
		"migrate.wizard.confirm_prompt",
		"migrate.wizard.confirm_lossy",
		"migrate.wizard.confirm_remap",
		"migrate.wizard.remap_header",
		"migrate.wizard.remap_row",
		"migrate.wizard.prompt_store_action",
		"migrate.wizard.prompt_fingerprint",
		"migrate.wizard.prompt_playbook_vars",
		"migrate.wizard.progress_phase1",
		"migrate.wizard.progress_phase2",
		"migrate.wizard.progress_dry_load",
		"migrate.wizard.summary_plan",
		"migrate.wizard.summary_apply",
		"migrate.wizard.summary_playbook",
		"migrate.wizard.finding_line",
		"migrate.wizard.sev.blocking",
		"migrate.wizard.sev.warning",
		"migrate.wizard.sev.info",
		"migrate.cli.help.root",
		"migrate.cli.help.plan",
		"migrate.cli.help.apply",
		"migrate.cli.help.playbook",
		"migrate.cli.help.version",
		"migrate.cli.version.output",
	}
}
