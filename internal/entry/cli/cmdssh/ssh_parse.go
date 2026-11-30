package cmdssh

import "github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"

// SSHCommandArgs 保存 `xops ssh` 参数解析产出的强类型命令行参数、Tier-1（CLI）选项层与 OpenSSH 控制标志。
type SSHCommandArgs = sshfmt.SSHCommandArgs

// ParseSSHArgs 按 OpenSSH ssh(1) 标准短选项习惯解析 `xops ssh` 后续参数列表。
func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	return sshfmt.ParseSSHArgs(args)
}
