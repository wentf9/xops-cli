package i18n

// core/internal/usecase/inventory 主机名规范化、目标歧义解析与节点重命名/派生 ID 同步错误及告警标识。
const (
	KeyUCInvCanonicalizeFailed    MessageID = "uc.inventory.canonicalize_failed"     // 主机名两轮 DNS 规范化失败
	KeyUCInvCanonCNAMECycle       MessageID = "uc.inventory.canon_cname_cycle"       // DNS 规范化检测到 CNAME 环路
	KeyUCInvCanonCNAMEHops        MessageID = "uc.inventory.canon_cname_hops"        // DNS 规范化 CNAME 追链超过跳数上限
	KeyUCInvCanonBudgetExceeded   MessageID = "uc.inventory.canon_budget_exceeded"   // DNS 规范化共享预算耗尽
	KeyUCInvCanonLookupFailed     MessageID = "uc.inventory.canon_lookup_failed"     // 主机名无法在配置域或 CNAME 规则下完成规范化
	KeyUCInvCanonInvalidTarget    MessageID = "uc.inventory.canon_invalid_target"    // DNS 规范化返回非法目标主机名
	KeyUCInvAmbiguousTarget       MessageID = "uc.inventory.ambiguous_target"        // 目标规格存在歧义，匹配多个托管节点
	KeyUCInvAmbiguousTargetDetail MessageID = "uc.inventory.ambiguous_target_detail" // 目标匹配多个托管节点的候选明细
	KeyUCInvRenameSameID          MessageID = "uc.inventory.rename_same_id"          // 重命名新节点 ID 与旧 ID 相同
	KeyUCInvRenamePendingConflict MessageID = "uc.inventory.rename_pending_conflict" // 节点存在在途首连租约禁止重命名或删除
	KeyUCInvRenamePolicyDrift     MessageID = "uc.inventory.rename_policy_drift"     // 重命名削弱安全护栏 node_overrides 保护
	KeyUCInvStaleNodeIDHint       MessageID = "uc.inventory.stale_node_id_hint"      // 节点 ID 与当前目标端点/用户失配提示
)
