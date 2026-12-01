package i18n

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// 本文件声明 ADR-020 Phase P4-T1 为交互式 SFTP Shell（internal/entry/sftpshell/**）新增的强类型 MessageID 常量。
// 规范英文兜底与键清单由兄弟叶包 internal/i18n/internal/rootcatalog/sftp 承载，并在 keys_root_spec.go 与 locales/{en,zh}/sftpshell.yaml 保持 100% 双射。
const (
	// P4-T1 SFTP Shell 新增结构化错误键（规范英文兜底登记于 internal/rootcatalog/sftp）。
	KeySFTPPasteTooLarge           domi18n.MessageID = "sftpshell.err.paste_too_large"           // 括号粘贴超过字节上限
	KeySFTPGlobLimitExceeded       domi18n.MessageID = "sftpshell.err.glob_limit_exceeded"       // glob 展开命中数超过上限
	KeySFTPGlobNoMatch             domi18n.MessageID = "sftpshell.err.glob_no_match"             // glob 模式未命中任何条目
	KeySFTPGlobInvalidPattern      domi18n.MessageID = "sftpshell.err.glob_invalid_pattern"      // glob 通配语法非法
	KeySFTPExtendedUnsupported     domi18n.MessageID = "sftpshell.err.extended_unsupported"      // 引擎未实现 ExtendedShellClient
	KeySFTPOverwriteAborted        domi18n.MessageID = "sftpshell.err.overwrite_aborted"         // 用户取消覆写目标文件
	KeySFTPOverwriteNonInteractive domi18n.MessageID = "sftpshell.err.overwrite_non_interactive" // 非交互模式拒绝隐式覆写（需 -f）
	KeySFTPLocalExecEmpty          domi18n.MessageID = "sftpshell.err.local_exec_empty"          // 本机命令为空
	KeySFTPRemoteExecEmpty         domi18n.MessageID = "sftpshell.err.remote_exec_empty"         // 远端命令为空
	KeySFTPRemoteExecNotStarted    domi18n.MessageID = "sftpshell.err.remote_exec_not_started"   // 远端命令未启动
	KeySFTPRemoteExecExitCode      domi18n.MessageID = "sftpshell.err.remote_exec_exit_code"     // 远端命令非零退出码
	KeySFTPRemoteExecSignal        domi18n.MessageID = "sftpshell.err.remote_exec_signal"        // 远端命令被信号终止
	KeySFTPLocalExecExitCode       domi18n.MessageID = "sftpshell.err.local_exec_exit_code"      // 本机命令非零退出码
	KeySFTPLocalExecSignal         domi18n.MessageID = "sftpshell.err.local_exec_signal"         // 本机命令被信号终止

	// P4-T1 SFTP Shell 新增交互确认、输出、警告与主题帮助键（纯展示类）。
	KeySFTPConfirmOverwrite   domi18n.MessageID = "sftpshell.prompt.confirm_overwrite" // 覆写目标交互确认提示
	KeySFTPOutputCopied       domi18n.MessageID = "sftpshell.output.copied"            // cp 远端复制完成输出行
	KeySFTPOutputLocalMkdir   domi18n.MessageID = "sftpshell.output.local_mkdir"       // lmkdir 本机建目录完成输出
	KeySFTPOutputLocalRemoved domi18n.MessageID = "sftpshell.output.local_removed"     // lrm 本机删除完成输出
	KeySFTPOutputLocalCopied  domi18n.MessageID = "sftpshell.output.local_copied"      // lcp 本机复制完成输出
	KeySFTPOutputLocalMoved   domi18n.MessageID = "sftpshell.output.local_moved"       // lmv 本机移动完成输出
	KeySFTPHistoryWarnLoad    domi18n.MessageID = "sftpshell.msg.history_load_warn"    // 历史加载失败非致命警告
	KeySFTPHistoryWarnSave    domi18n.MessageID = "sftpshell.msg.history_save_warn"    // 历史保存失败非致命警告
	KeySFTPHelpCP             domi18n.MessageID = "sftpshell.help.cp"                  // cp 命令主题帮助
	KeySFTPHelpLL             domi18n.MessageID = "sftpshell.help.ll"                  // ll 命令主题帮助
	KeySFTPHelpGlob           domi18n.MessageID = "sftpshell.help.glob"                // glob 命令主题帮助
	KeySFTPHelpLocalOps       domi18n.MessageID = "sftpshell.help.local_ops"           // lmkdir/lrm/lcp/lmv 主题帮助
	KeySFTPHelpLocalExec      domi18n.MessageID = "sftpshell.help.local_exec"          // !/lexec 命令主题帮助
	KeySFTPHelpShell          domi18n.MessageID = "sftpshell.help.shell"               // shell 命令主题帮助
	KeySFTPHelpExec           domi18n.MessageID = "sftpshell.help.exec"                // exec 命令主题帮助
)
