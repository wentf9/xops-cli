package i18n

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// 本文件声明 ADR-020 Phase P4-T2 新增的 TUI 管理与可观测工作台强类型 MessageID 常量。
// 规范英文兜底与键清单由兄弟叶包 internal/i18n/internal/rootcatalog/tui 承载，并在 keys_root_spec.go 与 locales/{en,zh}/tui.yaml 保持 100% 双射。
const (
	// P4-T2 TUI 结构化错误键（在 internal/rootcatalog/tui 中登记规范英文兜底模板）。
	KeyTUIErrVaultControlUnsupported domi18n.MessageID = "tui.err.vault_control_unsupported" // 当前引擎不支持凭据库加解锁控制
	KeyTUIErrVaultPassphraseEmpty    domi18n.MessageID = "tui.err.vault_passphrase_empty"    // 凭据库解锁口令为空
	KeyTUIErrVaultLock               domi18n.MessageID = "tui.err.vault_lock"                // 凭据库锁定失败包装前缀
	KeyTUIErrVaultUnlock             domi18n.MessageID = "tui.err.vault_unlock"              // 凭据库解锁失败包装前缀
	KeyTUIErrInventoryMutUnsupported domi18n.MessageID = "tui.err.inventory_mut_unsupported" // 当前引擎不支持资产写操作
	KeyTUIErrDockerListUnsupported   domi18n.MessageID = "tui.err.docker_list_unsupported"   // 当前引擎不支持 Docker 容器列举
	KeyTUIErrNodeReadOnly            domi18n.MessageID = "tui.err.node_read_only"            // 目标节点只读不可修改或删除
	KeyTUIErrNoManagedNodeSelected   domi18n.MessageID = "tui.err.no_managed_node_selected"  // 未选中托管节点
	KeyTUIErrNodeFormField           domi18n.MessageID = "tui.err.node_form_field"           // 节点表单字段校验失败
	KeyTUIErrNodeSave                domi18n.MessageID = "tui.err.node_save"                 // 节点保存失败包装前缀
	KeyTUIErrNodeDelete              domi18n.MessageID = "tui.err.node_delete"               // 节点删除失败包装前缀
	KeyTUIErrProbe                   domi18n.MessageID = "tui.err.probe"                     // 连通性与 Shell 探测失败包装前缀
	KeyTUIErrBatchTagEmpty           domi18n.MessageID = "tui.err.batch_tag_empty"           // 批量标签弹窗未填新增或移除标签
	KeyTUIErrBatchTag                domi18n.MessageID = "tui.err.batch_tag"                 // 批量标签更新失败包装前缀
	KeyTUIErrLogSourceInvalid        domi18n.MessageID = "tui.err.log_source_invalid"        // 日志源配置无效
	KeyTUIErrDockerList              domi18n.MessageID = "tui.err.docker_list"               // 远端 Docker 容器列举失败包装前缀

	// P4-T2 指标排序、方向、进度条与暂停态纯展示键。
	KeyTUISortPID                domi18n.MessageID = "tui.sort.pid"                  // 进程排序方式：PID
	KeyTUISortOrderAsc           domi18n.MessageID = "tui.sort.order_asc"            // 进程排序方向：升序
	KeyTUISortOrderDesc          domi18n.MessageID = "tui.sort.order_desc"           // 进程排序方向：降序
	KeyTUIMetricsPausedBadge     domi18n.MessageID = "tui.metrics.paused_badge"      // 指标视图暂停标识徽章
	KeyTUIMetricsCPULabel        domi18n.MessageID = "tui.metrics.cpu_bar_label"     // CPU 进度条标签
	KeyTUIMetricsMemLabel        domi18n.MessageID = "tui.metrics.mem_bar_label"     // 内存进度条标签
	KeyTUIStatusMetricsPaused    domi18n.MessageID = "tui.status.metrics_paused"     // 指标刷新已暂停状态提示
	KeyTUIStatusMetricsResumed   domi18n.MessageID = "tui.status.metrics_resumed"    // 指标刷新已恢复状态提示
	KeyTUIStatusProcessSortOrder domi18n.MessageID = "tui.status.process_sort_order" // 进程排序方向已切换状态提示

	// P4-T2 主机多选、3 实体 CRUD、探测与批量标签状态与展示键。
	KeyTUIHostsSelectedCount     domi18n.MessageID = "tui.hosts.selected_count"     // 主机视图多选计数标签
	KeyTUIStatusSelectionUpdated domi18n.MessageID = "tui.status.selection_updated" // 多选集合变更提示
	KeyTUIStatusSavingNode       domi18n.MessageID = "tui.status.saving_node"       // 正在保存节点提示
	KeyTUIStatusNodeSaved        domi18n.MessageID = "tui.status.node_saved"        // 节点保存成功提示
	KeyTUIStatusDeletingNode     domi18n.MessageID = "tui.status.deleting_node"     // 正在删除节点提示
	KeyTUIStatusNodeDeleted      domi18n.MessageID = "tui.status.node_deleted"      // 节点删除成功提示
	KeyTUIStatusProbing          domi18n.MessageID = "tui.status.probing"           // 正在探测目标 Shell 提示
	KeyTUIStatusProbeOK          domi18n.MessageID = "tui.status.probe_ok"          // 探测成功结果摘要
	KeyTUIStatusBatchTagging     domi18n.MessageID = "tui.status.batch_tagging"     // 正在批量更新标签提示
	KeyTUIStatusBatchTagDone     domi18n.MessageID = "tui.status.batch_tag_done"    // 批量标签更新汇总提示

	// P4-T2 Vault 加解锁控制与纯 []byte 掩码弹窗展示键。
	KeyTUIStatusVaultLocking    domi18n.MessageID = "tui.status.vault_locking"     // 正在锁定凭据库提示
	KeyTUIStatusVaultLocked     domi18n.MessageID = "tui.status.vault_locked"      // 凭据库已锁定提示
	KeyTUIStatusVaultUnlocking  domi18n.MessageID = "tui.status.vault_unlocking"   // 正在解锁凭据库提示
	KeyTUIStatusVaultUnlocked   domi18n.MessageID = "tui.status.vault_unlocked"    // 凭据库已解锁提示
	KeyTUIModalVaultTitle       domi18n.MessageID = "tui.modal.vault.title"        // 解锁凭据库弹窗标题
	KeyTUIModalVaultModePass    domi18n.MessageID = "tui.modal.vault.mode_pass"    // 口令模式提示
	KeyTUIModalVaultModeKeyFile domi18n.MessageID = "tui.modal.vault.mode_keyfile" // 密钥文件模式提示
	KeyTUIModalVaultPassLabel   domi18n.MessageID = "tui.modal.vault.pass_label"   // 掩码口令输入标签
	KeyTUIModalVaultHint        domi18n.MessageID = "tui.modal.vault.hint"         // 解锁弹窗操作提示

	// P4-T2 节点 CRUD、删除确认与批量标签弹窗展示键。
	KeyTUIModalNodeNewTitle        domi18n.MessageID = "tui.modal.node.new_title"        // 新建托管节点弹窗标题
	KeyTUIModalNodeEditTitle       domi18n.MessageID = "tui.modal.node.edit_title"       // 编辑托管节点弹窗标题
	KeyTUIModalNodeFieldID         domi18n.MessageID = "tui.modal.node.field_id"         // 节点 ID 字段标签
	KeyTUIModalNodeFieldEndpoint   domi18n.MessageID = "tui.modal.node.field_endpoint"   // 地址端点字段标签
	KeyTUIModalNodeFieldUser       domi18n.MessageID = "tui.modal.node.field_user"       // SSH 用户名字段标签
	KeyTUIModalNodeFieldAuth       domi18n.MessageID = "tui.modal.node.field_auth"       // 认证方式字段标签
	KeyTUIModalNodeFieldCredential domi18n.MessageID = "tui.modal.node.field_credential" // 私钥路径或凭据引用字段标签
	KeyTUIModalNodeFieldAliases    domi18n.MessageID = "tui.modal.node.field_aliases"    // 别名列表字段标签
	KeyTUIModalNodeFieldTags       domi18n.MessageID = "tui.modal.node.field_tags"       // 标签列表字段标签
	KeyTUIModalNodeFieldGroup      domi18n.MessageID = "tui.modal.node.field_group"      // 分组字段标签
	KeyTUIModalNodeFieldPrivilege  domi18n.MessageID = "tui.modal.node.field_privilege"  // 提权策略字段标签
	KeyTUIModalNodeFieldDesc       domi18n.MessageID = "tui.modal.node.field_desc"       // 节点描述字段标签
	KeyTUIModalNodeHint            domi18n.MessageID = "tui.modal.node.hint"             // 节点表单操作提示
	KeyTUIModalDeleteTitle         domi18n.MessageID = "tui.modal.delete.title"          // 删除节点确认弹窗标题
	KeyTUIModalDeleteBody          domi18n.MessageID = "tui.modal.delete.body"           // 删除节点确认正文
	KeyTUIModalDeleteHint          domi18n.MessageID = "tui.modal.delete.hint"           // 删除确认弹窗操作提示
	KeyTUIModalBatchTagTitle       domi18n.MessageID = "tui.modal.batch_tag.title"       // 批量标签弹窗标题
	KeyTUIModalBatchTagAdd         domi18n.MessageID = "tui.modal.batch_tag.add"         // 新增标签字段标签
	KeyTUIModalBatchTagRemove      domi18n.MessageID = "tui.modal.batch_tag.remove"      // 移除标签字段标签
	KeyTUIModalBatchTagHint        domi18n.MessageID = "tui.modal.batch_tag.hint"        // 批量标签弹窗操作提示

	// P4-T2 日志源选择、Docker 选择器、搜索过滤高亮与扩展帮助展示键。
	KeyTUIModalLogsTitle             domi18n.MessageID = "tui.modal.logs.title"              // 日志源选择弹窗标题
	KeyTUIModalLogsTabFile           domi18n.MessageID = "tui.modal.logs.tab_file"           // 手动远端日志路径选项卡
	KeyTUIModalLogsTabDocker         domi18n.MessageID = "tui.modal.logs.tab_docker"         // Docker 容器选项卡
	KeyTUIModalLogsPathLabel         domi18n.MessageID = "tui.modal.logs.path_label"         // 远端日志路径标签
	KeyTUIModalLogsDockerLoading     domi18n.MessageID = "tui.modal.logs.docker_loading"     // Docker 容器加载中提示
	KeyTUIModalLogsDockerEmpty       domi18n.MessageID = "tui.modal.logs.docker_empty"       // Docker 容器空列表提示
	KeyTUIModalLogsHint              domi18n.MessageID = "tui.modal.logs.hint"               // 日志源弹窗操作提示
	KeyTUILogsToolbar                domi18n.MessageID = "tui.logs.toolbar"                  // 日志视图状态工具栏
	KeyTUIToggleOn                   domi18n.MessageID = "tui.toggle.on"                     // 开关状态：开
	KeyTUIToggleOff                  domi18n.MessageID = "tui.toggle.off"                    // 开关状态：关
	KeyTUIStatusLogsFilterToggled    domi18n.MessageID = "tui.status.logs_filter_toggled"    // 日志过滤开关状态提示
	KeyTUIStatusLogsHighlightToggled domi18n.MessageID = "tui.status.logs_highlight_toggled" // 日志高亮开关状态提示
	KeyTUIStatusLogsMatchNav         domi18n.MessageID = "tui.status.logs_match_nav"         // 日志搜索匹配项跳转提示
	KeyTUIStatusLogsNoMatch          domi18n.MessageID = "tui.status.logs_no_match"          // 日志无匹配提示
	KeyTUIStatusDockerLoaded         domi18n.MessageID = "tui.status.docker_loaded"          // Docker 容器列表加载完成提示
	KeyTUIHelpExtended               domi18n.MessageID = "tui.help.extended"                 // 扩展工作台快捷键帮助说明

	// ADR-021 统一资产视图与简化节点表单新增展示键（仅登记于 rootcatalog/tui.AllKeys()）。
	KeyTUIHostsDefaultIdentity          domi18n.MessageID = "tui.hosts.default_identity"            // 主机视图顶栏默认身份徽章
	KeyTUIHostsProfilesLabel            domi18n.MessageID = "tui.hosts.profiles_label"              // 主机视图节点绑定模板标签
	KeyTUIHostsSyncSource               domi18n.MessageID = "tui.hosts.sync_source"                 // 主机视图节点同步来源标签
	KeyTUIModalNodeFieldProfiles        domi18n.MessageID = "tui.modal.node.field_profiles"         // 节点表单复用模板字段标签
	KeyTUIModalNodeFieldSyncSource      domi18n.MessageID = "tui.modal.node.field_sync_source"      // 节点表单只读同步来源字段标签
	KeyTUIModalNodeOptionalIdentityHint domi18n.MessageID = "tui.modal.node.optional_identity_hint" // 节点表单可选身份继承提示
)
