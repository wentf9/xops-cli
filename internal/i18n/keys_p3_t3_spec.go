package i18n

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// 本文件声明 ADR-020 Phase P3-T3（hosts probe / add-node --verify、creds 8 项运维与 MFA 子命令、
// doctor --fix 与 ssh/scp/sftp --remember）新增的强类型 MessageID 常量；
// 规范英文兜底与索引落位 internal/rootcatalog/catalog_p3_t3_spec.go。
const (
	// P3-T3 展示类消息键（仅登记于 rootcatalog.AllKeys()，零影子兜底）。
	KeyCLIRememberSaved            domi18n.MessageID = "cli.remember.saved"               // --remember 首连建档成功提示
	KeyCLIHostsProbeSummary        domi18n.MessageID = "cli.hosts.probe_summary"          // hosts probe 汇总行
	KeyCLIHostsProbeOK             domi18n.MessageID = "cli.hosts.probe_ok"               // hosts probe 单目标成功行
	KeyCLIHostsProbeOKPriv         domi18n.MessageID = "cli.hosts.probe_ok_priv"          // hosts probe 单目标成功行（含提权）
	KeyCLIHostsProbeFail           domi18n.MessageID = "cli.hosts.probe_fail"             // hosts probe 单目标失败行
	KeyCLIHostsVerifyEnrolled      domi18n.MessageID = "cli.hosts.verify_enrolled"        // hosts add-node --verify 入库成功行
	KeyCLIHostsRenameOK            domi18n.MessageID = "cli.hosts.rename_ok"              // hosts rename-node 成功汇总行
	KeyCLIHostsSyncRenameLine      domi18n.MessageID = "cli.hosts.sync_rename_line"       // hosts update-host/identity/node 联动改名明细行
	KeyCLIHostsPolicyDriftWarn     domi18n.MessageID = "cli.hosts.policy_drift_warn"      // 重命名削弱护栏 node_overrides 警告行
	KeyCLIHostsStaleIDWarn         domi18n.MessageID = "cli.hosts.stale_id_warn"          // 节点 ID 与目标端点/用户失配告警行
	KeyCLIVaultInspectSummary      domi18n.MessageID = "cli.vault.inspect_summary"        // creds inspect 汇总行
	KeyCLIVaultInspectKDF          domi18n.MessageID = "cli.vault.inspect_kdf"            // creds inspect KDF 明细行
	KeyCLIVaultRewrapOK            domi18n.MessageID = "cli.vault.rewrap_ok"              // creds rewrap 完成摘要行
	KeyCLIVaultReencryptOK         domi18n.MessageID = "cli.vault.reencrypt_ok"           // creds reencrypt 完成摘要行
	KeyCLIVaultCloneOK             domi18n.MessageID = "cli.vault.clone_ok"               // creds clone 完成摘要行
	KeyCLIVaultRestoreOK           domi18n.MessageID = "cli.vault.restore_ok"             // creds restore 完成摘要行
	KeyCLIVaultPruneOK             domi18n.MessageID = "cli.vault.prune_ok"               // creds prune 完成摘要行
	KeyCLIVaultEnrollTOTPOK        domi18n.MessageID = "cli.vault.enroll_totp_ok"         // creds enroll-totp 完成摘要行
	KeyCLIVaultEnrollChallengeOK   domi18n.MessageID = "cli.vault.enroll_challenge_ok"    // creds enroll-challenge 完成摘要行
	KeyCLIDoctorFixSummary         domi18n.MessageID = "cli.doctor.fix_summary"           // doctor --fix 汇总行
	KeyCLIDoctorFixActionLine      domi18n.MessageID = "cli.doctor.fix_action_line"       // doctor --fix 动作明细行（含主体）
	KeyCLIDoctorFixActionLineNoSub domi18n.MessageID = "cli.doctor.fix_action_line_nosub" // doctor --fix 动作明细行（无主体）

	// P3-T3 命令行错误与交互采密提示键（登记于 rootcatalog.ErrorKeys() 与 rootcatalog.Lookup）。
	KeyCLIRememberAliasRequiresFlag         domi18n.MessageID = "cli.err.remember.alias_requires_remember"       // --alias 必须与 --remember 同时使用
	KeyCLIRememberConflictFlag              domi18n.MessageID = "cli.err.remember.conflict_flag"                 // --remember 与指定标志互斥
	KeyCLIRememberSCPModeConflict           domi18n.MessageID = "cli.err.remember.scp_mode_conflict"             // scp --remember 仅支持单机上传/下载
	KeyCLIHostsProbeTargetConflict          domi18n.MessageID = "cli.err.hosts.probe_target_conflict"            // hosts probe 位置目标与批量选择器互斥
	KeyCLIHostsProbeMissingTarget           domi18n.MessageID = "cli.err.hosts.probe_missing_target"             // hosts probe 缺少目标或选择器
	KeyCLIHostsProbeSavePrivProfileConflict domi18n.MessageID = "cli.err.hosts.probe_save_priv_profile_conflict" // hosts probe --privilege --save 与带口令引用的继承模板提权冲突
	KeyCLIHostsVerifyUpdateConflict         domi18n.MessageID = "cli.err.hosts.verify_update_conflict"           // --verify 仅支持 add-node/create-node
	KeyCLIHostsBundleIncomplete             domi18n.MessageID = "cli.err.hosts.bundle_incomplete"                // 内联三实体包需要同时提供 --address 与 --user
	KeyCLIHostsUpdateSharedRefConflict      domi18n.MessageID = "cli.err.hosts.update_shared_ref_conflict"       // 内联更新禁止覆写被其他节点共享的主机或身份
	KeyCLIHostsNewIDSyncConflict            domi18n.MessageID = "cli.err.hosts.new_id_sync_conflict"             // --new-id 与 --sync-id 互斥
	KeyCLIHostsRenameFlagUpdateOnly         domi18n.MessageID = "cli.err.hosts.rename_flag_update_only"          // 重命名/级联标志仅支持 update-node
	KeyCLIVaultRewrapKDFIncomplete          domi18n.MessageID = "cli.err.vault.rewrap_kdf_incomplete"            // --kdf-* 三元组必须同时指定
	KeyCLIVaultRewrapKDFModeConflict        domi18n.MessageID = "cli.err.vault.rewrap_kdf_mode_conflict"         // --kdf-* 仅适用于 passphrase 模式
	KeyCLIVaultRewrapKeyFileConflict        domi18n.MessageID = "cli.err.vault.rewrap_keyfile_mode_conflict"     // --key-file 仅适用于 key_file 模式
	KeyCLIVaultIdentityArgConflict          domi18n.MessageID = "cli.err.vault.identity_arg_conflict"            // 位置参数与 --id/--identity-id 互斥
	KeyCLIDoctorFixFlagRequiresFix          domi18n.MessageID = "cli.err.doctor.fix_flag_requires_fix"           // 修复专用标志必须与 --fix 组合
	KeyCLIDoctorFixRequiresConfirm          domi18n.MessageID = "cli.err.doctor.fix_requires_confirm"            // 非 dry-run 的 doctor --fix 必须显式传入 --yes 确认
	KeyCLIExecBatchPrivTimeoutUnsupported   domi18n.MessageID = "cli.err.exec.batch_priv_timeout_unsupported"    // 批量 exec 禁止静默忽略 --privilege-timeout
	KeyInteractVaultRewrapCurTitle          domi18n.MessageID = "interact.vault.rewrap_cur_title"                // 交互采密：当前主口令标题
	KeyInteractVaultRewrapCurPrompt         domi18n.MessageID = "interact.vault.rewrap_cur_prompt"               // 交互采密：当前主口令提示
	KeyInteractVaultRewrapNewTitle          domi18n.MessageID = "interact.vault.rewrap_new_title"                // 交互采密：新主口令标题
	KeyInteractVaultRewrapNewPrompt         domi18n.MessageID = "interact.vault.rewrap_new_prompt"               // 交互采密：新主口令提示
	KeyInteractVaultReencryptTitle          domi18n.MessageID = "interact.vault.reencrypt_title"                 // 交互采密：重加密主口令标题
	KeyInteractVaultReencryptPrompt         domi18n.MessageID = "interact.vault.reencrypt_prompt"                // 交互采密：重加密主口令提示
	KeyInteractVaultEnrollTOTPTitle         domi18n.MessageID = "interact.vault.enroll_totp_title"               // 交互采密：TOTP 种子标题
	KeyInteractVaultEnrollTOTPPrompt        domi18n.MessageID = "interact.vault.enroll_totp_prompt"              // 交互采密：TOTP 种子提示
)
