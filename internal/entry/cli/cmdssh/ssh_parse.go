package cmdssh

import "github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"

// SSHCommandArgs 保存 `xops ssh` 参数解析产出的强类型命令行参数、通用标志、Tier-1（CLI）选项层与 OpenSSH 控制标志。
type SSHCommandArgs = sshfmt.SSHCommandArgs

// ParseSSHArgs 委托 cliflag.Parse(clispec.SSH(), args) 解析 `xops ssh` 短/长选项、目标主机与远端命令参数。
func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	return sshfmt.ParseSSHArgs(args)
}
