package baduc

import (
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestExemptInTestFile(t *testing.T) {
	var rfs ports.RemoteFSPort
	if rfs != nil {
		_, _ = rfs.ReadLink("/a")
	}
}
