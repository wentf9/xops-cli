//go:build !unix && !windows

package vaultagent

func HardenProcessMemory() error {
	return nil
}
