package cmdssh

import "github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"

type execArgs = sshfmt.ExecArgs

func parseExecArgs(args []string) (execArgs, error) {
	return sshfmt.ParseExecArgs(args)
}
