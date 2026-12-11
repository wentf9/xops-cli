//go:build !unix && !windows

package sys

import "os"

func probeStreamFileTTYColsOS(*os.File) streamTTYColsResult {
	return streamTTYColsResult{}
}

func enableConsoleVTOutputOS(*os.File) {}
