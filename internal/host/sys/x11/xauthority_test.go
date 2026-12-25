package x11

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

func encodeTestXAuthEntry(family uint16, addr, num, name, data []byte) []byte {
	var buf bytes.Buffer
	writeU16 := func(v uint16) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], v)
		buf.Write(b[:])
	}
	writeField := func(f []byte) {
		writeU16(uint16(len(f)))
		buf.Write(f)
	}
	writeU16(family)
	writeField(addr)
	writeField(num)
	writeField(name)
	writeField(data)
	return buf.Bytes()
}

func assertEphemeralBoxEquals(t *testing.T, box *secret.EphemeralBox, want []byte) {
	t.Helper()
	if box == nil || !box.IsValid() {
		t.Fatalf("EphemeralBox invalid: %v", box)
	}
	err := box.Open(func(got *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(want), func(expected *secret.SecretBox) error {
			if !got.Equal(expected) {
				return errors.New("cookie mismatch")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("EphemeralBox secret verification failed: %v", err)
	}
}

func TestXAuthorityBinaryParsingAndFamilyMatching(t *testing.T) {
	defer goleak.VerifyNone(t)

	cLocal0 := bytes.Repeat([]byte{0x11}, 16)
	cLocal10 := bytes.Repeat([]byte{0x22}, 16)
	cIPv4 := bytes.Repeat([]byte{0x33}, 16)
	cIPv6 := bytes.Repeat([]byte{0x44}, 16)
	cWild := bytes.Repeat([]byte{0x55}, 16)
	cWildNum := bytes.Repeat([]byte{0x66}, 16)
	cOtherProto := bytes.Repeat([]byte{0x77}, 16)
	cXQuartz := bytes.Repeat([]byte{0x88}, 16)

	ip4 := netip.MustParseAddr("192.0.2.9").As4()
	ip6 := netip.MustParseAddr("2001:db8::9").As16()
	loop4 := netip.MustParseAddr("127.0.0.1").As4()

	var blob bytes.Buffer
	// Put FamilyWild FIRST to verify exact match beats wildcard regardless of order.
	blob.Write(encodeTestXAuthEntry(xauthFamilyWild, nil, []byte("0"), []byte(x11AuthProtoMIT), cWild))
	// Non-MIT protocol must be ignored.
	blob.Write(encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), []byte("0"), []byte("XDM-AUTHORIZATION-1"), cOtherProto))
	// Empty data must be ignored.
	blob.Write(encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), []byte("0"), []byte(x11AuthProtoMIT), nil))
	// Exact matches.
	blob.Write(encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), []byte("0"), []byte(x11AuthProtoMIT), cLocal0))
	blob.Write(encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), []byte("10"), []byte(x11AuthProtoMIT), cLocal10))
	blob.Write(encodeTestXAuthEntry(xauthFamilyInternet, ip4[:], []byte("3"), []byte(x11AuthProtoMIT), cIPv4))
	blob.Write(encodeTestXAuthEntry(xauthFamilyInternet6, ip6[:], []byte("4"), []byte(x11AuthProtoMIT), cIPv6))
	blob.Write(encodeTestXAuthEntry(xauthFamilyLocal, []byte("/private/tmp/launch/org.xquartz"), []byte("5"), []byte(x11AuthProtoMIT), cXQuartz))

	cases := []struct {
		name      string
		raw       []byte
		display   string
		localHost string
		want      []byte
		wantFound bool
	}{
		{
			name:      "family_local_beats_wild",
			raw:       blob.Bytes(),
			display:   ":0.1",
			localHost: "workstation",
			want:      cLocal0,
			wantFound: true,
		},
		{
			name:      "family_local_unix_display_10",
			raw:       blob.Bytes(),
			display:   "unix:10",
			localHost: "workstation",
			want:      cLocal10,
			wantFound: true,
		},
		{
			name:      "family_wild_when_hostname_differs",
			raw:       blob.Bytes(),
			display:   ":0",
			localHost: "other-host",
			want:      cWild,
			wantFound: true,
		},
		{
			name:      "family_internet_ipv4",
			raw:       blob.Bytes(),
			display:   "192.0.2.9:3.0",
			localHost: "workstation",
			want:      cIPv4,
			wantFound: true,
		},
		{
			name:      "family_internet6_ipv6",
			raw:       blob.Bytes(),
			display:   "[2001:db8::9]:4.2",
			localHost: "workstation",
			want:      cIPv6,
			wantFound: true,
		},
		{
			name:      "macos_xquartz_socket_path_match",
			raw:       blob.Bytes(),
			display:   "/private/tmp/launch/org.xquartz:5.1",
			localHost: "other-host",
			want:      cXQuartz,
			wantFound: true,
		},
		{
			name:      "empty_number_acts_as_wildcard",
			raw:       encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), nil, []byte(x11AuthProtoMIT), cWildNum),
			display:   ":42",
			localHost: "workstation",
			want:      cWildNum,
			wantFound: true,
		},
		{
			name:      "localhost_matches_ipv4_loopback",
			raw:       encodeTestXAuthEntry(xauthFamilyInternet, loop4[:], []byte("7"), []byte(x11AuthProtoMIT), cIPv4),
			display:   "localhost:7",
			localHost: "workstation",
			want:      cIPv4,
			wantFound: true,
		},
		{
			name:      "no_match_different_display",
			raw:       encodeTestXAuthEntry(xauthFamilyLocal, []byte("workstation"), []byte("0"), []byte(x11AuthProtoMIT), cLocal0),
			display:   ":99",
			localHost: "workstation",
			wantFound: false,
		},
		{
			name:      "empty_xauthority_file",
			raw:       nil,
			display:   ":0",
			localHost: "workstation",
			wantFound: false,
		},
	}

	ent := sys.NewCryptoEntropy()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			disp, err := ParseDisplay(tc.display)
			if err != nil {
				t.Fatalf("ParseDisplay(%q): %v", tc.display, err)
			}
			box, found, err := sealMatchedXAuthorityBytes(tc.raw, disp, tc.localHost, ent, false)
			if err != nil {
				t.Fatalf("sealMatchedXAuthorityBytes error: %v", err)
			}
			if found != tc.wantFound {
				t.Fatalf("found = %v, want %v", found, tc.wantFound)
			}
			if tc.wantFound {
				defer box.Wipe()
				assertEphemeralBoxEquals(t, box, tc.want)
			}
		})
	}
}

func TestXAuthorityCorruptAndOversizedFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	disp, err := ParseDisplay(":0")
	if err != nil {
		t.Fatal(err)
	}
	ent := sys.NewCryptoEntropy()

	corruptInputs := [][]byte{
		{0x01},                               // 1-byte family
		{0x01, 0x00, 0x00},                   // truncated addr len
		{0x01, 0x00, 0x00, 0x05, 'a', 'b'},   // truncated addr payload
		{0x01, 0x00, 0x00, 0x00, 0x00, 0x02}, // truncated number payload
	}
	for i, raw := range corruptInputs {
		if _, _, err := sealMatchedXAuthorityBytes(raw, disp, "host", ent, false); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("corrupt[%d] error = %v, want ErrCorruptData", i, err)
		}
	}

	// Oversized file (> 1 MiB) via OperatorReadFS must return ErrLimitExceeded.
	oversized := bytes.Repeat([]byte{0x00}, maxXAuthorityBytes+1)
	readFS := memReadFS{files: map[string][]byte{"/home/ops/.Xauthority": oversized}}
	xaPath, err := pathalg.ParseLocalSourcePath("/home/ops/.Xauthority")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readAndMatchXAuthorityFile(context.Background(), readFS, xaPath, disp, "host", ent); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("oversized .Xauthority error = %v, want ErrLimitExceeded", err)
	}
}

func TestScoreTCPXAuth_RejectsUnicodeCaseFoldHost(t *testing.T) {
	loop4 := netip.MustParseAddr("127.0.0.1").As4()
	dispLongS := Display{kind: DisplayKindTCP, host: "localho\u017ft", valid: true}
	if score := scoreTCPXAuth(xauthFamilyInternet, loop4[:], dispLongS, "workstation"); score != 0 {
		t.Fatalf("scoreTCPXAuth(localho\\u017ft) = %d, want 0", score)
	}
	dispHostLongS := Display{kind: DisplayKindTCP, host: "xop\u017f", valid: true}
	if score := scoreTCPXAuth(xauthFamilyLocal, []byte("xops"), dispHostLongS, "xops"); score != 0 {
		t.Fatalf("scoreTCPXAuth(xop\\u017f vs localHost=xops) = %d, want 0", score)
	}
}
