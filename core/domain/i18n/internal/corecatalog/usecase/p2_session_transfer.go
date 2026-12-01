package usecase

// lookupP2SessionTransfer 返回 ADR-020 Phase P2-T1（session / transfer / automation）新增消息键的规范英文兜底模板。
func lookupP2SessionTransfer(id string) string {
	switch id {
	case "uc.sess.priv_direct_tty_unsupported":
		return "privileged interactive PTY is unsupported over native OpenSSH ControlMaster"
	case "uc.sess.spill_symlink_rejected":
		return "remote spill directory {path} must not be a symlink"
	case "uc.sess.spill_home_drift":
		return "remote home directory changed between authorization and spill write"
	case "uc.sess.spill_size_limit":
		return "remote spill output ({size} bytes) exceeds limit ({limit} bytes)"
	case "uc.transfer.local_fs_op_forbidden":
		return "local filesystem operation {action} is forbidden in this context"
	case "uc.transfer.local_protected_path":
		return "local path {path} is protected and cannot be modified"
	case "uc.transfer.self_copy_forbidden":
		return "source {src} and destination {dst} refer to the same remote file"
	case "uc.transfer.subtree_overlap":
		return "destination {dst} lies inside source directory {src}"
	case "uc.transfer.relay_hop_capacity":
		return "remote relay exceeded per-hop connection capacity on shared jump host (increase MaxConnsPerHop >= 2)"
	case "uc.transfer.batch_failed":
		return "batch SCP upload failed ({succeeded} succeeded, {failed} failed)"
	case "uc.transfer.patch_fuzzy_multi":
		return "patch edit {index} matched {count} fuzzy locations at lines {lines} and replace_all is false"
	default:
		return ""
	}
}

func keysP2SessionTransfer() []string {
	return []string{
		"uc.sess.priv_direct_tty_unsupported",
		"uc.sess.spill_home_drift",
		"uc.sess.spill_size_limit",
		"uc.sess.spill_symlink_rejected",
		"uc.transfer.batch_failed",
		"uc.transfer.local_fs_op_forbidden",
		"uc.transfer.local_protected_path",
		"uc.transfer.patch_fuzzy_multi",
		"uc.transfer.relay_hop_capacity",
		"uc.transfer.self_copy_forbidden",
		"uc.transfer.subtree_overlap",
	}
}
