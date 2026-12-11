package main

import (
	"flag"
	"runtime/debug"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
)

func runBypassExamples(eng *engine.Engine) {
	eng.Session().InteractiveSSH()                // want `seamguard\[SG-02\]: .*internal/entry/internal/sshlaunch`
	eng.Session().StartControlMaster()            // 合法：SG-02 已移除 StartControlMaster 透传包裹限制
	eng.Session().ActivateSSHPolicyForwards()     // want `seamguard\[SG-02\]: .*internal/entry/internal/sshlaunch`
	_ = osfs.IsPathWithinRoot("/root", "/root/a") // want `seamguard\[SG-04\]: .*internal/host/pathwire\.ValidateMCPSandboxExclusion`
	_, _ = debug.ReadBuildInfo()                  // want `seamguard\[SG-05\]: .*internal/buildinfo\.ResolveBuildInfo`
	flag.Parse()                                  // want `seamguard\[SG-10a\]: .*internal/cliflag`
}

func main() {}
