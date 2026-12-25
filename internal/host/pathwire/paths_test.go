package pathwire

import "testing"

func TestEqualNormPathFor_StrictASCIIFold(t *testing.T) {
	if !equalNormPathFor(`C:\Users\Ops\Key`, "c:/users/ops/key/", true) {
		t.Fatal("case-insensitive ASCII path match should succeed")
	}
	if equalNormPathFor("C:\\Users\\\u212A\\key", `C:\Users\k\key`, true) {
		t.Fatal("Kelvin sign U+212A must NOT match ASCII 'k' in equalNormPathFor")
	}
	if equalNormPathFor("C:\\Users\\\u017Fecret\\key", `C:\Users\secret\key`, true) {
		t.Fatal("Long S U+017F must NOT match ASCII 's' in equalNormPathFor")
	}
	if equalNormPathFor("/Users/Ops/Key", "/users/ops/key", false) {
		t.Fatal("case-sensitive comparison must not fold ASCII")
	}
}
