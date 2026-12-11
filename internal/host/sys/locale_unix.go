//go:build !windows

package sys

func detectOSLocaleTag() string {
	return ""
}
