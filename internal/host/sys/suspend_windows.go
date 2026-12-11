//go:build windows

package sys

import "github.com/wentf9/xops-cli/core/domain/security"

func checkSuspendProcessGroupOS() (security.Verdict, error) {
	return security.VerdictDeny, nil
}
