package badflag

import (
	"flag"
	"testing"
)

func TestStdlibFlagExemptInTestFile(t *testing.T) {
	_ = flag.NewFlagSet("test", flag.ContinueOnError)
}
