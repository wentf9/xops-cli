//go:build linux

package secretservice

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestDBusSecretSignatureABI(t *testing.T) {
	const want = "(oayays)"
	if got := dbus.SignatureOf(dbusSecret{}).String(); got != want {
		t.Fatalf("dbus.SignatureOf(dbusSecret{}) = %q, want %q", got, want)
	}
}
