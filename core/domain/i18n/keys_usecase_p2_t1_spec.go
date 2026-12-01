package i18n

// 本文件声明 ADR-020 Phase P2-T1（session / transfer / automation 用例）新增强类型 MessageID 常量。
const (
	KeyUCSessPrivDirectTTYUnsupported MessageID = "uc.sess.priv_direct_tty_unsupported" // 原生 OpenSSH ControlMaster 不支持提权交互 PTY 握手
	KeyUCSessSpillSymlinkRejected     MessageID = "uc.sess.spill_symlink_rejected"      // 远端输出落盘目录路径为符号链接被安全拒绝
	KeyUCSessSpillHomeDrift           MessageID = "uc.sess.spill_home_drift"            // 远端主目录在授权与后置落盘之间发生漂移
	KeyUCSessSpillSizeLimit           MessageID = "uc.sess.spill_size_limit"            // 远端输出落盘体积超出 10 MiB 硬上限
	KeyUCTransferLocalFsOpForbidden   MessageID = "uc.transfer.local_fs_op_forbidden"   // 非显式 CLI 或 MCP 视图下禁止本地文件系统写操作
	KeyUCTransferLocalProtectedPath   MessageID = "uc.transfer.local_protected_path"    // 本地目标路径命中受保护路径规则禁止修改
	KeyUCTransferSelfCopyForbidden    MessageID = "uc.transfer.self_copy_forbidden"     // 远端源与目的指向同一文件（同路径或同 dev/ino）禁止自拷贝
	KeyUCTransferSubtreeOverlap       MessageID = "uc.transfer.subtree_overlap"         // 递归中继目的路径落入源目录子树内禁止无限递归拷贝
	KeyUCTransferRelayHopCapacity     MessageID = "uc.transfer.relay_hop_capacity"      // 共享中间跳板主机触发单跳连接配额上限提示
	KeyUCTransferBatchFailed          MessageID = "uc.transfer.batch_failed"            // 批量 SCP 上传存在失败节点汇总错误
	KeyUCTransferPatchFuzzyMulti      MessageID = "uc.transfer.patch_fuzzy_multi"       // 模糊缩进补丁命中多处冲突位置且未开启 replace_all
)
