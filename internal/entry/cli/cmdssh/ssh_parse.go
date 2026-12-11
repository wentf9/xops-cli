package cmdssh

import "github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"

type SSHCommandArgs = sshfmt.SSHCommandArgs

func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	return sshfmt.ParseSSHArgs(args)
}
