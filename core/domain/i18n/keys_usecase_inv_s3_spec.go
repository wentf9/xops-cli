package i18n

// core/internal/usecase/inventory 目标歧义解析、节点重命名/派生 ID 同步、Profile/AdHocRule 与声明式同步错误及告警标识。
const (
	KeyUCInvAmbiguousTarget           MessageID = "uc.inventory.ambiguous_target"             // 目标规格存在歧义，匹配多个托管节点
	KeyUCInvAmbiguousTargetDetail     MessageID = "uc.inventory.ambiguous_target_detail"      // 目标匹配多个托管节点的候选明细
	KeyUCInvRenameSameID              MessageID = "uc.inventory.rename_same_id"               // 重命名新节点 ID 与旧 ID 相同
	KeyUCInvRenamePendingConflict     MessageID = "uc.inventory.rename_pending_conflict"      // 节点存在在途首连租约禁止重命名或删除
	KeyUCInvRenamePolicyDrift         MessageID = "uc.inventory.rename_policy_drift"          // 重命名削弱安全护栏 node_overrides 保护
	KeyUCInvStaleNodeIDHint           MessageID = "uc.inventory.stale_node_id_hint"           // 节点 ID 与当前目标端点/用户失配提示
	KeyUCInvProfileNotFound           MessageID = "uc.inventory.profile_not_found"            // 指定复用模板 Profile 不存在
	KeyUCInvAdHocProfileMissing       MessageID = "uc.inventory.adhoc_profile_missing"        // 命中临时主机规则但关联 Profile 不存在
	KeyUCInvAdHocRuleProfileProtected MessageID = "uc.inventory.adhoc_rule_profile_protected" // 严格代理/MCP 模式禁止修改被只读 adhoc_rules 引用的 Profile
	KeyUCInvSyncPruneForbidden        MessageID = "uc.inventory.sync_prune_forbidden"         // 严格代理/MCP 模式禁止执行 prune 同步裁剪
	KeyUCInvImportFileForbidden       MessageID = "uc.inventory.import_file_forbidden"        // 严格代理/MCP 模式禁止执行带 follow_includes 的文件导入
	KeyUCInvSyncScopeRequired         MessageID = "uc.inventory.sync_scope_required"          // upsert 或 prune 同步模式必须提供规范 sync_source 作用域
)
