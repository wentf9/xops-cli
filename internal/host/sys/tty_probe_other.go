//go:build !unix && !windows

package sys

import "os"

func probeStreamFileTTYOS(*os.File) streamTTYProbeResult {
	return streamTTYProbeResult{}
}
