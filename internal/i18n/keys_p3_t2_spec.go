package i18n

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// 本文件声明 ADR-020 Phase P3-T2（CLI 统一提权、exec --shell/脚本模式、scp 批量/中继与进度条）
// 新增的强类型 MessageID 常量；规范英文兜底与索引落位 internal/rootcatalog/catalog_p3_t2_spec.go，
// 双语 YAML 词条由 Wave 2 P3-T3 统一双射同步。
const (
	// P3-T2 展示与提示类消息键（仅登记于 rootcatalog.AllKeys()，零影子兜底）。
	KeyCLIExecBatchPromptSeqNote domi18n.MessageID = "cli.exec.batch_prompt_seq_note" // 批量 --prompt-password 顺序执行提示
	KeyCLISCPBatchSummary        domi18n.MessageID = "cli.scp.batch_summary"          // 批量 SCP 上传汇总行
	KeyCLISCPBatchNodeOK         domi18n.MessageID = "cli.scp.batch_node_ok"          // 批量 SCP 单节点上传成功行
	KeyCLISCPBatchNodeFail       domi18n.MessageID = "cli.scp.batch_node_fail"        // 批量 SCP 单节点上传失败行
	KeyCLISCPRelayed             domi18n.MessageID = "cli.scp.relayed"                // 远端到远端 SCP 中继完成摘要行

	// P3-T2 命令行参数与冲突错误键（登记于 rootcatalog.ErrorKeys() 与 rootcatalog.Lookup）。
	KeyCLIExecShellConflictCmd          domi18n.MessageID = "cli.err.exec.shell_conflict_cmd"       // --shell 与位置命令参数互斥
	KeyCLIExecScriptEmpty               domi18n.MessageID = "cli.err.exec.script_empty"             // 脚本输入为空
	KeyCLIExecScriptNoPTY               domi18n.MessageID = "cli.err.exec.script_no_pty"            // 脚本模式禁止分配 PTY
	KeyCLISCPIFileForbidden             domi18n.MessageID = "cli.err.scp.ifile_forbidden"           // -I/--ifile 在 v2 永久不支持
	KeyCLISCPBatchRemoteConflict        domi18n.MessageID = "cli.err.scp.batch_remote_conflict"     // 批量 SCP 禁止端点带 host: 前缀
	KeyCLISCPRelayFlagConflict          domi18n.MessageID = "cli.err.scp.relay_flag_conflict"       // 中继专用提权标志仅限双远端直转
	KeyCLISCPPrivilegeRequiredForServer domi18n.MessageID = "cli.err.scp.sftp_server_requires_priv" // --sftp-server 必须搭配活跃提权模式
	KeyCLISSHPrivFlagConflict           domi18n.MessageID = "cli.err.ssh.privilege_conflict"        // ssh 提权选项与控制/无命令标志互斥
)
