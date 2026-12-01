package i18n

// core/internal/usecase/{credential,inventory,observability} ADR-020 P2-T2 哨兵与上下文错误/诊断标识（18 个）。
const (
	// credential: Vault 维护端口与 DoctorFix 诊断/修复键。
	KeyUCCredVaultMaintUnavail     MessageID = "uc.credential.vault_maint_unavailable"  // 凭据库不支持维护操作端口
	KeyUCCredVaultConfigSyncFailed MessageID = "uc.credential.vault_config_sync_failed" // Rewrap 后同步解锁配置失败
	KeyUCCredDoctorFixUnavail      MessageID = "uc.credential.doctor_fix_unavailable"   // DoctorFix 缺少必需依赖
	KeyUCCredDoctorFixTighten      MessageID = "uc.credential.doctor_fix_tighten"       // 收敛本地路径仅所有者访问权限
	KeyUCCredDoctorFixReconcile    MessageID = "uc.credential.doctor_fix_reconcile"     // 对账死亡进程审计旁路锁
	KeyUCCredDoctorFixPrune        MessageID = "uc.credential.doctor_fix_prune"         // 清理离线凭据库孤儿暂存与残余目录
	KeyUCCredDoctorFixFingerprint  MessageID = "uc.credential.doctor_fix_fingerprint"   // 补算并写回加密私钥 INV-F1 公钥指纹
	KeyUCCredDoctorFixAmbiguousKey MessageID = "uc.credential.doctor_fix_ambiguous_key" // 同一身份多把私钥指纹不唯一跳过自动回填
	KeyUCCredDoctorFixSkipped      MessageID = "uc.credential.doctor_fix_skipped"       // 跳过单条白名单修复动作
	KeyUCCredDoctorFixFailed       MessageID = "uc.credential.doctor_fix_failed"        // 单条白名单修复动作执行失败

	// inventory: 3 实体原子 Upsert、RememberTarget、EnrollTOTP 与 EnrollChallenge 键。
	KeyUCInvBundleRefMismatch     MessageID = "uc.inventory.bundle_ref_mismatch"     // 节点 HostRef/IdentityRef 与提交包实体标识不一致
	KeyUCInvRememberRequiresCLI   MessageID = "uc.inventory.remember_requires_cli"   // 记忆首连目标仅允许显式 CLI 调用
	KeyUCInvRememberOriginForbid  MessageID = "uc.inventory.remember_origin_forbid"  // 仅允许记忆 AdHoc 或 OpenSSHVirtual 来源目标
	KeyUCInvRememberTrustRequired MessageID = "uc.inventory.remember_trust_required" // 记忆目标前必须确认主机密钥受信任
	KeyUCInvRememberAuthForbidden MessageID = "uc.inventory.remember_auth_forbidden" // 记忆目标严禁包含密码或明文认证方式
	KeyUCInvChallengeRuleExists   MessageID = "uc.inventory.challenge_rule_exists"   // 目标身份已存在同名质询应答规则
	KeyUCInvChallengeRuleInvalid  MessageID = "uc.inventory.challenge_rule_invalid"  // 质询应答规则无效

	// observability: 只读 Docker 容器列表枚举键。
	KeyUCObsDockerListFailed MessageID = "uc.observability.docker_list_failed" // 列举远端 Docker 容器失败
)
