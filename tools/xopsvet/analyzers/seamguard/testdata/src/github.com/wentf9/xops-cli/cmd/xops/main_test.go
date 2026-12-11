package main

import (
	"flag"
	"runtime/debug"
	"testing"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
)

func TestExemptInCmdTest(t *testing.T) {
	var eng engine.Engine
	eng.Session().InteractiveSSH()
	_ = osfs.IsPathWithinRoot("/a", "/a/b")
	_, _ = debug.ReadBuildInfo()
	_ = flag.NewFlagSet("t", flag.ContinueOnError)
}
