package sys

import (
	"io"
	"os"
)

const maxStreamUnwrapHops = 8

type streamWriterUnwrapper interface {
	Unwrap() io.Writer
}

func unwrapStreamFile(v any) *os.File {
	cur := v
	for range maxStreamUnwrapHops + 1 {
		if cur == nil {
			return nil
		}
		if f, ok := cur.(*os.File); ok {
			return f
		}
		u, ok := cur.(streamWriterUnwrapper)
		if !ok {
			return nil
		}
		next := u.Unwrap()
		if next == nil {
			return nil
		}
		cur = next
	}
	return nil
}

type streamTTYProbeResult struct {
	isTTY bool
}

func IsStreamTTY(v any) bool {
	f := unwrapStreamFile(v)
	if f == nil {
		return false
	}
	return probeStreamFileTTYOS(f).isTTY
}
