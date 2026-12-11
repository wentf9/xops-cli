package pathwire

import "github.com/wentf9/xops-cli/core/osfs"

// ValidateMCPSandboxExclusion 位于规范属主包 internal/host/pathwire，允许调用 core/osfs.IsPathWithinRoot。
func ValidateMCPSandboxExclusion(root, target string) bool {
	return osfs.IsPathWithinRoot(root, target)
}
