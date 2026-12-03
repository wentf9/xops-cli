// Package tui 为 internal/i18n 提供 ADR-020 Phase P4-T2 TUI 工作台消息键的纯内存查表叶包。
//
// 核心约束：
//   - 归属 internal/i18n/internal/rootcatalog/** 绝对无环叶包，0 仓内依赖、生产代码仅导入标准库 "slices"；
//   - 由 internal/i18n/keys_root_spec.go 直接汇聚，0 xopsvet 护栏修改。
package tui

import "slices"

// Lookup 返回 P4-T2 TUI 错误类消息键对应的规范英文兜底模板；未命中或纯展示键返回空串。
func Lookup(id string) string {
	switch id {
	case "tui.err.vault_control_unsupported":
		return "vault lock/unlock control is not supported by the current engine"
	case "tui.err.vault_passphrase_empty":
		return "vault passphrase cannot be empty"
	case "tui.err.vault_lock":
		return "vault lock"
	case "tui.err.vault_unlock":
		return "vault unlock"
	case "tui.err.inventory_mut_unsupported":
		return "inventory mutations are not supported by the current engine"
	case "tui.err.docker_list_unsupported":
		return "docker container listing is not supported by the current engine"
	case "tui.err.node_read_only":
		return "target {target} is read-only ({origin}) and cannot be modified"
	case "tui.err.no_managed_node_selected":
		return "no managed node selected"
	case "tui.err.node_form_field":
		return "invalid node field {field}"
	case "tui.err.node_save":
		return "save node ({target})"
	case "tui.err.node_delete":
		return "delete node ({target})"
	case "tui.err.probe":
		return "probe ({target})"
	case "tui.err.batch_tag_empty":
		return "specify at least one tag to add or remove"
	case "tui.err.batch_tag":
		return "batch tag update"
	case "tui.err.log_source_invalid":
		return "invalid log source"
	case "tui.err.docker_list":
		return "list docker containers ({target})"
	default:
		return ""
	}
}

// ErrorKeys 返回 P4-T2 TUI 须登记规范英文兜底模板的全部错误键（有序、去重、独立副本）。
func ErrorKeys() []string {
	out := []string{
		"tui.err.batch_tag",
		"tui.err.batch_tag_empty",
		"tui.err.docker_list",
		"tui.err.docker_list_unsupported",
		"tui.err.inventory_mut_unsupported",
		"tui.err.log_source_invalid",
		"tui.err.no_managed_node_selected",
		"tui.err.node_delete",
		"tui.err.node_form_field",
		"tui.err.node_read_only",
		"tui.err.node_save",
		"tui.err.probe",
		"tui.err.vault_control_unsupported",
		"tui.err.vault_lock",
		"tui.err.vault_passphrase_empty",
		"tui.err.vault_unlock",
	}
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
}

// AllKeys 返回 P4-T2 TUI 声明的全部消息键（含错误键与纯展示键，有序、去重、独立副本）。
func AllKeys() []string {
	display := []string{
		"tui.help.extended",
		"tui.hosts.default_identity",
		"tui.hosts.profiles_label",
		"tui.hosts.selected_count",
		"tui.hosts.sync_source",
		"tui.logs.toolbar",
		"tui.metrics.cpu_bar_label",
		"tui.metrics.mem_bar_label",
		"tui.metrics.paused_badge",
		"tui.modal.batch_tag.add",
		"tui.modal.batch_tag.hint",
		"tui.modal.batch_tag.remove",
		"tui.modal.batch_tag.title",
		"tui.modal.delete.body",
		"tui.modal.delete.hint",
		"tui.modal.delete.title",
		"tui.modal.logs.docker_empty",
		"tui.modal.logs.docker_loading",
		"tui.modal.logs.hint",
		"tui.modal.logs.path_label",
		"tui.modal.logs.tab_docker",
		"tui.modal.logs.tab_file",
		"tui.modal.logs.title",
		"tui.modal.node.edit_title",
		"tui.modal.node.field_aliases",
		"tui.modal.node.field_auth",
		"tui.modal.node.field_credential",
		"tui.modal.node.field_desc",
		"tui.modal.node.field_endpoint",
		"tui.modal.node.field_group",
		"tui.modal.node.field_id",
		"tui.modal.node.field_privilege",
		"tui.modal.node.field_profiles",
		"tui.modal.node.field_sync_source",
		"tui.modal.node.field_tags",
		"tui.modal.node.field_user",
		"tui.modal.node.hint",
		"tui.modal.node.new_title",
		"tui.modal.node.optional_identity_hint",
		"tui.modal.vault.hint",
		"tui.modal.vault.mode_keyfile",
		"tui.modal.vault.mode_pass",
		"tui.modal.vault.pass_label",
		"tui.modal.vault.title",
		"tui.sort.order_asc",
		"tui.sort.order_desc",
		"tui.sort.pid",
		"tui.status.batch_tag_done",
		"tui.status.batch_tagging",
		"tui.status.deleting_node",
		"tui.status.docker_loaded",
		"tui.status.logs_filter_toggled",
		"tui.status.logs_highlight_toggled",
		"tui.status.logs_match_nav",
		"tui.status.logs_no_match",
		"tui.status.metrics_paused",
		"tui.status.metrics_resumed",
		"tui.status.node_deleted",
		"tui.status.node_saved",
		"tui.status.probe_ok",
		"tui.status.probing",
		"tui.status.process_sort_order",
		"tui.status.saving_node",
		"tui.status.selection_updated",
		"tui.status.vault_locked",
		"tui.status.vault_locking",
		"tui.status.vault_unlocked",
		"tui.status.vault_unlocking",
		"tui.toggle.off",
		"tui.toggle.on",
	}
	out := append(ErrorKeys(), display...)
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
}
