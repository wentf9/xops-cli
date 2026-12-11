package sys

import "io"

type streamTTYColsResult struct {
	cols int
	ok   bool
}

func StreamTTYCols(w io.Writer) (int, bool) {
	f := unwrapStreamFile(w)
	if f == nil {
		return 0, false
	}
	res := probeStreamFileTTYColsOS(f)
	return res.cols, res.ok
}

func EnableStreamVTOutput(w io.Writer) {
	f := unwrapStreamFile(w)
	if f == nil {
		return
	}
	enableConsoleVTOutputOS(f)
}
