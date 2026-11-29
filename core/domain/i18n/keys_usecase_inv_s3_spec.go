package i18n

// core/internal/usecase/inventory ADR-019 S3-T1 主机名规范化哨兵与上下文错误标识（1 哨兵 + 5 上下文）。
const (
	KeyUCInvCanonicalizeFailed  MessageID = "uc.inventory.canonicalize_failed"   // 主机名两轮 DNS 规范化失败
	KeyUCInvCanonCNAMECycle     MessageID = "uc.inventory.canon_cname_cycle"     // DNS 规范化检测到 CNAME 环路
	KeyUCInvCanonCNAMEHops      MessageID = "uc.inventory.canon_cname_hops"      // DNS 规范化 CNAME 追链超过跳数上限
	KeyUCInvCanonBudgetExceeded MessageID = "uc.inventory.canon_budget_exceeded" // DNS 规范化共享预算耗尽
	KeyUCInvCanonLookupFailed   MessageID = "uc.inventory.canon_lookup_failed"   // 主机名无法在配置域或 CNAME 规则下完成规范化
	KeyUCInvCanonInvalidTarget  MessageID = "uc.inventory.canon_invalid_target"  // DNS 规范化返回非法目标主机名
)
