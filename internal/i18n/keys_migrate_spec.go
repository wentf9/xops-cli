package i18n

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// 本文件声明独立迁移工具 cmd/xops-migrate 与 internal/migrate/**
// （legacyschema / legacyvault / transform / apply / wizard）的强类型 MessageID 常量。
// 严格恪守 ADR-018 锁版边界：全部迁移文案归属根模块 internal/i18n，零新增 CoreKeys。
const (
	// legacyschema 旧 Schema v1 拒载、旧 Schema v2 配置与旧 Playbook 解码错误键。
	KeyMigrateSchemaV1Unsupported            domi18n.MessageID = "migrate.schema.v1_unsupported"             // 旧 Schema v1 不支持直迁（哨兵）
	KeyMigrateSchemaV1ArtifactDetected       domi18n.MessageID = "migrate.schema.v1_artifact_detected"       // 检测到旧 Schema v1 残留文件
	KeyMigrateSchemaV1MissingVersion         domi18n.MessageID = "migrate.schema.v1_missing_version"         // 缺失 schema_version 按旧 v1 拒载
	KeyMigrateSchemaUnsupportedVersion       domi18n.MessageID = "migrate.schema.unsupported_version"        // 不支持的旧 Schema 版本（哨兵）
	KeyMigrateSchemaUnsupportedVersionDetail domi18n.MessageID = "migrate.schema.unsupported_version_detail" // 不支持的旧 schema_version 明细
	KeyMigrateSchemaInvalidConfig            domi18n.MessageID = "migrate.schema.invalid_config"             // 旧配置无效（哨兵）
	KeyMigrateSchemaInvalidPlaybook          domi18n.MessageID = "migrate.schema.invalid_playbook"           // 旧 Playbook 无效（哨兵）
	KeyMigrateSchemaEmptyInput               domi18n.MessageID = "migrate.schema.empty_input"                // 旧 YAML 输入为空
	KeyMigrateSchemaYAMLDecodeFailed         domi18n.MessageID = "migrate.schema.yaml_decode_failed"         // 旧 YAML 解码失败
	KeyMigrateSchemaMultipleDocs             domi18n.MessageID = "migrate.schema.multiple_docs"              // 旧 YAML 含多文档
	KeyMigrateSchemaRootMustBeMapping        domi18n.MessageID = "migrate.schema.root_must_be_mapping"       // 旧 YAML 根节点非映射
	KeyMigrateSchemaDuplicateKey             domi18n.MessageID = "migrate.schema.duplicate_key"              // 旧 YAML 映射存在重复键
	KeyMigrateSchemaAliasForbidden           domi18n.MessageID = "migrate.schema.alias_forbidden"            // 旧 YAML 禁止锚点/别名
	KeyMigrateSchemaPlaintextForbidden       domi18n.MessageID = "migrate.schema.plaintext_forbidden"        // 旧 Schema v2 含禁止的明文机密字段
	KeyMigrateSchemaUnknownField             domi18n.MessageID = "migrate.schema.unknown_field"              // 旧 YAML 包含未知字段
	KeyMigrateSchemaInvalidField             domi18n.MessageID = "migrate.schema.invalid_field"              // 旧 YAML 字段值非法
	KeyMigrateSchemaInvalidFieldValue        domi18n.MessageID = "migrate.schema.invalid_field_value"        // 旧 YAML 字段取值非法（含值）
	KeyMigrateSchemaInvalidDuration          domi18n.MessageID = "migrate.schema.invalid_duration"           // 旧 YAML 时长字段非法
	KeyMigrateSchemaInvalidSSHOption         domi18n.MessageID = "migrate.schema.invalid_ssh_option"         // 旧 ssh_options 条目非法
	KeyMigrateSchemaDuplicateSSHOption       domi18n.MessageID = "migrate.schema.duplicate_ssh_option"       // 旧 ssh_options 存在重复键
	KeyMigrateSchemaInvalidPort              domi18n.MessageID = "migrate.schema.invalid_port"               // 旧主机端口非法
	KeyMigrateSchemaInvalidPlaybookVersion   domi18n.MessageID = "migrate.schema.invalid_playbook_version"   // 旧 Playbook 声明不受支持的版本
	KeyMigrateSchemaPlaybookNoSteps          domi18n.MessageID = "migrate.schema.playbook_no_steps"          // 旧 Playbook 缺少步骤
	KeyMigrateSchemaPlaybookNoTargets        domi18n.MessageID = "migrate.schema.playbook_no_targets"        // 旧 Playbook 缺少目标选择器
	KeyMigrateSchemaPlaybookStepAction       domi18n.MessageID = "migrate.schema.playbook_step_action"       // 旧 Playbook 步骤动作数量非法
	KeyMigrateSchemaDetectFailed             domi18n.MessageID = "migrate.schema.detect_failed"              // 检查目录旧 v1 文件失败
	KeyMigrateSchemaSymlinkRejected          domi18n.MessageID = "migrate.schema.symlink_rejected"           // 拒绝旧 v1 符号链接或非常规文件
	KeyMigrateSchemaNilContext               domi18n.MessageID = "migrate.schema.nil_context"                // 迁移上下文为 nil
	KeyMigrateSchemaNilFS                    domi18n.MessageID = "migrate.schema.nil_fs"                     // ScopedRootFS 依赖为 nil

	// legacyvault 旧离线库验签解密、过期跳过、三平台旧钥匙串与外部存储错误/诊断键。
	KeyMigrateVaultCorrupt              domi18n.MessageID = "migrate.vault.corrupt"                // 旧凭据库损坏或不可读（哨兵）
	KeyMigrateVaultMagicMismatch        domi18n.MessageID = "migrate.vault.magic_mismatch"         // 旧库文件魔数头不匹配
	KeyMigrateVaultMetaHashMismatch     domi18n.MessageID = "migrate.vault.meta_hash_mismatch"     // CURRENT MetaHash 与 vault.meta 摘要不匹配
	KeyMigrateVaultStoreIDMismatch      domi18n.MessageID = "migrate.vault.store_id_mismatch"      // 旧库 StoreID 与预期不匹配
	KeyMigrateVaultUnsupportedWrap      domi18n.MessageID = "migrate.vault.unsupported_wrap"       // 不支持的旧库密钥包装模式
	KeyMigrateVaultDecryptFailed        domi18n.MessageID = "migrate.vault.decrypt_failed"         // 解密旧离线库失败
	KeyMigrateVaultItemDecryptFailed    domi18n.MessageID = "migrate.vault.item_decrypt_failed"    // 解密旧库单个条目失败
	KeyMigrateVaultItemNotFound         domi18n.MessageID = "migrate.vault.item_not_found"         // 旧凭据条目缺失
	KeyMigrateVaultExpiredSkipped       domi18n.MessageID = "migrate.vault.expired_skipped"        // 默认跳过过期旧凭据条目提示
	KeyMigrateVaultPassphraseRequired   domi18n.MessageID = "migrate.vault.passphrase_required"    // 解锁旧口令离线库缺少主口令
	KeyMigrateVaultKeyFileFailed        domi18n.MessageID = "migrate.vault.key_file_failed"        // 校验并读取旧密钥文件失败
	KeyMigrateVaultKeychainReadFailed   domi18n.MessageID = "migrate.vault.keychain_read_failed"   // 读取旧系统钥匙串条目失败
	KeyMigrateVaultMacOSCDHashDenied    domi18n.MessageID = "migrate.vault.macos_cdhash_denied"    // macOS 钥匙串 CDHash/签名 ACL 拒绝（-25293/-25308）
	KeyMigrateVaultExternalDenied       domi18n.MessageID = "migrate.vault.external_denied"        // 读取旧 pass/helper 需显式授权
	KeyMigrateVaultExternalReadFailed   domi18n.MessageID = "migrate.vault.external_read_failed"   // 从旧外部存储拉取凭据失败
	KeyMigrateVaultKeyFingerprintFailed domi18n.MessageID = "migrate.vault.key_fingerprint_failed" // 推导 SSH 公钥指纹失败
	KeyMigrateVaultSymlinkRejected      domi18n.MessageID = "migrate.vault.symlink_rejected"       // 旧库目录内存在符号链接或非预期文件类型

	// transform 纯转换引擎、6 类残余不兼容项与 ID/引用重映射诊断键。
	KeyMigrateTransformFailed                domi18n.MessageID = "migrate.transform.failed"                     // 配置转换失败（哨兵）
	KeyMigrateTransformBlockingIssues        domi18n.MessageID = "migrate.transform.blocking_issues"            // 存在未解决阻断项
	KeyMigrateTransformGuardrailDisabled     domi18n.MessageID = "migrate.transform.guardrail_disabled"         // guardrail.disabled=true 收紧提示
	KeyMigrateTransformGuardrailFallback     domi18n.MessageID = "migrate.transform.guardrail_fallback"         // guardrail.no_elicit_fallback 收紧提示
	KeyMigrateTransformLegacyStoreRehome     domi18n.MessageID = "migrate.transform.legacy_store_rehome"        // pass/helper v1 存储处置提示
	KeyMigrateTransformMissingFingerprint    domi18n.MessageID = "migrate.transform.missing_fingerprint"        // 缺 key_fingerprint 且无法本地补算提示
	KeyMigrateTransformIDRemapped            domi18n.MessageID = "migrate.transform.id_remapped"                // 非合规旧标识符确定性重映射提示
	KeyMigrateTransformSecretRefRemapped     domi18n.MessageID = "migrate.transform.secret_ref_remapped"        // 凭据引用联动重映射提示
	KeyMigrateTransformPlaybookTemplate      domi18n.MessageID = "migrate.transform.playbook_template"          // 非 template 步骤含 {{ 模板语法阻断提示
	KeyMigrateTransformPlaybookSudoCopy      domi18n.MessageID = "migrate.transform.playbook_sudo_copy"         // copy/template 启用 sudo 阻断提示
	KeyMigrateTransformPlaybookHostsNeedCfg  domi18n.MessageID = "migrate.transform.playbook_hosts_need_config" // targets.hosts 展开缺少 --config
	KeyMigrateTransformPlaybookHostUnmatched domi18n.MessageID = "migrate.transform.playbook_host_unmatched"    // targets.hosts 未匹配到受管节点
	KeyMigrateTransformIgnoredCacheTTL       domi18n.MessageID = "migrate.transform.ignored_cache_ttl"          // 忽略 cache_ttl 警告
	KeyMigrateTransformIgnoredMCPField       domi18n.MessageID = "migrate.transform.ignored_mcp_field"          // 忽略旧版 mcp 细粒度超时警告
	KeyMigrateTransformIgnoredUnknownField   domi18n.MessageID = "migrate.transform.ignored_unknown_field"      // 忽略旧版未知字段警告
	KeyMigrateTransformIgnoredAuditLog       domi18n.MessageID = "migrate.transform.ignored_audit_log"          // 旧 guardrail.audit_log 原位保留不带入 v2 警告
	KeyMigrateTransformIgnoredCanonicalize   domi18n.MessageID = "migrate.transform.ignored_canonicalize"       // 忽略已移除的旧版 canonicalize_* 选项并提示迁移至 dns.search_domains
	KeyMigrateTransformFingerprintDerived    domi18n.MessageID = "migrate.transform.fingerprint_derived"        // 本地成功补算公钥指纹提示
	KeyMigrateTransformInvalidRef            domi18n.MessageID = "migrate.transform.invalid_ref"                // 实体引用了未定义资产或存储
	KeyMigrateTransformAmbiguousRef          domi18n.MessageID = "migrate.transform.ambiguous_ref"              // 实体引用了跨旧定义共享的歧义别名

	// apply 两阶段原子落盘、防覆盖保护与 Dry-Load 自检错误/诊断键。
	KeyMigrateApplyFailed               domi18n.MessageID = "migrate.apply.failed"                  // 迁移落盘失败（哨兵）
	KeyMigrateApplyTargetExists         domi18n.MessageID = "migrate.apply.target_exists"           // 目标已存在拒绝覆盖
	KeyMigrateApplyPhase1Failed         domi18n.MessageID = "migrate.apply.phase1_failed"           // 阶段 1 凭据迁移失败（未写 config.yaml）
	KeyMigrateApplyVerifyMismatch       domi18n.MessageID = "migrate.apply.verify_mismatch"         // 写入凭据后回读校验不一致
	KeyMigrateApplyPhase2Failed         domi18n.MessageID = "migrate.apply.phase2_failed"           // 阶段 2 原子写出 config.yaml 失败
	KeyMigrateApplyKeyFileGenFailed     domi18n.MessageID = "migrate.apply.key_file_gen_failed"     // 生成新 32B vault.key 失败
	KeyMigrateApplyKnownHostsFailed     domi18n.MessageID = "migrate.apply.known_hosts_failed"      // 只读复制 known_hosts 失败
	KeyMigrateApplyDryLoadFailed        domi18n.MessageID = "migrate.apply.dry_load_failed"         // 落盘后引擎级 Dry-Load 自检失败
	KeyMigrateApplyDryLoadSecretMissing domi18n.MessageID = "migrate.apply.dry_load_secret_missing" // Dry-Load 自检未能验证凭据存在性
	KeyMigrateApplyMacOSVerifyOnly      domi18n.MessageID = "migrate.apply.macos_verify_only"       // macOS 同槽位只读核验未覆盖提示
	KeyMigrateApplyRollbackFailed       domi18n.MessageID = "migrate.apply.rollback_failed"         // 迁移失败后自动回滚未完全成功提示

	// wizard 交互决策、非交互 CI 阻断、新旧离线库口令提示与旧环境变量提示错误/诊断键。
	KeyMigrateWizardNonInteractiveBlocked domi18n.MessageID = "migrate.wizard.non_interactive_blocked" // 非交互 CI 存在未解决不兼容项阻断
	KeyMigrateWizardCanceled              domi18n.MessageID = "migrate.wizard.canceled"                // 用户取消迁移（哨兵）
	KeyMigrateWizardLegacyEnvHint         domi18n.MessageID = "migrate.wizard.legacy_env_hint"         // 检测到 XOPS_CONFIG_DIR 等旧环境变量提示
	KeyMigrateWizardInvalidChoice         domi18n.MessageID = "migrate.wizard.invalid_choice"          // 交互选择输入无效
	KeyMigrateWizardPromptPassphrase      domi18n.MessageID = "migrate.wizard.prompt_passphrase"       // 旧离线库主口令提示
	KeyMigrateWizardPromptNewPassphrase   domi18n.MessageID = "migrate.wizard.prompt_new_passphrase"   // 新版 v2 离线库设置主口令提示
	KeyMigrateWizardConfirmNewPassphrase  domi18n.MessageID = "migrate.wizard.confirm_new_passphrase"  // 新版 v2 离线库二次确认主口令提示
	KeyMigrateWizardPassphraseMismatch    domi18n.MessageID = "migrate.wizard.passphrase_mismatch"     // 新版 v2 离线库两次输入主口令不一致

	// cmd/xops-migrate 参数解析与文件边界错误键。
	KeyMigrateCLIUsage             domi18n.MessageID = "migrate.cli.err.usage"              // 命令行参数无效（哨兵）
	KeyMigrateCLIUnknownCommand    domi18n.MessageID = "migrate.cli.err.unknown_command"    // 未知子命令
	KeyMigrateCLIUnknownFlag       domi18n.MessageID = "migrate.cli.err.unknown_flag"       // 未知选项
	KeyMigrateCLIMissingFlagValue  domi18n.MessageID = "migrate.cli.err.missing_flag_value" // 选项缺少参数值
	KeyMigrateCLIMissingInput      domi18n.MessageID = "migrate.cli.err.missing_input"      // 缺少必需输入路径
	KeyMigrateCLISourceNotFound    domi18n.MessageID = "migrate.cli.err.source_not_found"   // 旧版配置文件不存在
	KeyMigrateCLIInvalidFlagValue  domi18n.MessageID = "migrate.cli.err.invalid_flag_value" // 选项取值非法
	KeyMigrateCLIMutuallyExclusive domi18n.MessageID = "migrate.cli.err.mutually_exclusive" // 互斥选项同时指定
	KeyMigrateCLIIOTooLarge        domi18n.MessageID = "migrate.cli.err.io_too_large"       // 输入文件超出字节上限

	// wizard 与 apply 人类可读进度、交互询问与报告汇总键（纯展示类，仅存于 migrate.yaml）。
	KeyMigrateWizardBanner             domi18n.MessageID = "migrate.wizard.banner"               // 迁移向导标题横幅
	KeyMigrateWizardOverwriteWarn      domi18n.MessageID = "migrate.wizard.overwrite_warn"       // --overwrite 覆盖风险与回滚边界显式警告
	KeyMigrateWizardConfirmPrompt      domi18n.MessageID = "migrate.wizard.confirm_prompt"       // 通用 yes/no 确认提示
	KeyMigrateWizardConfirmLossy       domi18n.MessageID = "migrate.wizard.confirm_lossy"        // 安全收紧/忽略选项确认提示
	KeyMigrateWizardConfirmRemap       domi18n.MessageID = "migrate.wizard.confirm_remap"        // 标识符重映射确认提示
	KeyMigrateWizardRemapHeader        domi18n.MessageID = "migrate.wizard.remap_header"         // 标识符重映射对照表标题
	KeyMigrateWizardRemapRow           domi18n.MessageID = "migrate.wizard.remap_row"            // 标识符重映射单行记录
	KeyMigrateWizardPromptStoreAction  domi18n.MessageID = "migrate.wizard.prompt_store_action"  // 旧 pass/helper 存储处置选择提示
	KeyMigrateWizardPromptFingerprint  domi18n.MessageID = "migrate.wizard.prompt_fingerprint"   // 缺失公钥指纹交互输入或剥离提示
	KeyMigrateWizardPromptPlaybookVars domi18n.MessageID = "migrate.wizard.prompt_playbook_vars" // Playbook 静态变量展开确认提示
	KeyMigrateWizardProgressPhase1     domi18n.MessageID = "migrate.wizard.progress_phase1"      // 阶段 1 凭据迁移进度行
	KeyMigrateWizardProgressPhase2     domi18n.MessageID = "migrate.wizard.progress_phase2"      // 阶段 2 配置落盘进度行
	KeyMigrateWizardProgressDryLoad    domi18n.MessageID = "migrate.wizard.progress_dry_load"    // 落盘后 Dry-Load 自检进度行
	KeyMigrateWizardSummaryPlan        domi18n.MessageID = "migrate.wizard.summary_plan"         // plan 子命令结果汇总行
	KeyMigrateWizardSummaryApply       domi18n.MessageID = "migrate.wizard.summary_apply"        // apply 子命令结果汇总行
	KeyMigrateWizardSummaryPlaybook    domi18n.MessageID = "migrate.wizard.summary_playbook"     // playbook 子命令结果汇总行
	KeyMigrateWizardFindingLine        domi18n.MessageID = "migrate.wizard.finding_line"         // 迁移诊断单条明细行
	KeyMigrateWizardSevBlocking        domi18n.MessageID = "migrate.wizard.sev.blocking"         // 迁移诊断级别：阻断
	KeyMigrateWizardSevWarning         domi18n.MessageID = "migrate.wizard.sev.warning"          // 迁移诊断级别：警告
	KeyMigrateWizardSevInfo            domi18n.MessageID = "migrate.wizard.sev.info"             // 迁移诊断级别：提示

	// cmd/xops-migrate 帮助与版本输出键（纯展示类，仅存于 migrate.yaml）。
	KeyMigrateCLIHelpRoot      domi18n.MessageID = "migrate.cli.help.root"      // xops-migrate 根命令帮助
	KeyMigrateCLIHelpPlan      domi18n.MessageID = "migrate.cli.help.plan"      // xops-migrate plan 帮助
	KeyMigrateCLIHelpApply     domi18n.MessageID = "migrate.cli.help.apply"     // xops-migrate apply 帮助
	KeyMigrateCLIHelpPlaybook  domi18n.MessageID = "migrate.cli.help.playbook"  // xops-migrate playbook 帮助
	KeyMigrateCLIHelpVersion   domi18n.MessageID = "migrate.cli.help.version"   // xops-migrate version 帮助
	KeyMigrateCLIVersionOutput domi18n.MessageID = "migrate.cli.version.output" // xops-migrate version 多行输出
)
