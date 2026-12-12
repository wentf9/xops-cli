package chanconn_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildRawX11Setup(byteOrder byte, major, minor uint16, authName string, authData []byte) []byte {
	var bo binary.ByteOrder = binary.BigEndian
	if byteOrder == 'l' {
		bo = binary.LittleEndian
	}
	namePad := (4 - (len(authName) % 4)) % 4
	dataPad := (4 - (len(authData) % 4)) % 4
	buf := make([]byte, 12+len(authName)+namePad+len(authData)+dataPad)
	buf[0] = byteOrder
	bo.PutUint16(buf[2:4], major)
	bo.PutUint16(buf[4:6], minor)
	bo.PutUint16(buf[6:8], uint16(len(authName)))
	bo.PutUint16(buf[8:10], uint16(len(authData)))
	copy(buf[12:], authName)
	copy(buf[12+len(authName)+namePad:], authData)
	return buf
}

func TestReadX11ConnectionSetup_EndianAndPadding(t *testing.T) {
	cases := []struct {
		name      string
		byteOrder byte
		major     uint16
		minor     uint16
		authName  string
		authData  []byte
	}{
		{
			name:      "LSB_MIT_16B",
			byteOrder: 'l',
			major:     11,
			minor:     0,
			authName:  chanconn.X11AuthProtoMIT,
			authData:  []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		},
		{
			name:      "MSB_UnalignedLengths",
			byteOrder: 'B',
			major:     11,
			minor:     1,
			authName:  "XDM-AUTHORIZATION-1",                // 19 bytes -> 1 pad byte
			authData:  []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee}, // 5 bytes -> 3 pad bytes
		},
		{
			name:      "LSB_EmptyAuth",
			byteOrder: 'l',
			major:     11,
			minor:     0,
			authName:  "",
			authData:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildRawX11Setup(tc.byteOrder, tc.major, tc.minor, tc.authName, tc.authData)
			rawWithTrailing := append(bytes.Clone(raw), []byte("trailing-x11-req")...)
			r := bytes.NewReader(rawWithTrailing)

			pkt, err := chanconn.ReadX11ConnectionSetup(r)
			if err != nil {
				t.Fatalf("ReadX11ConnectionSetup: %v", err)
			}
			if pkt.ByteOrder != tc.byteOrder || pkt.Major != tc.major || pkt.Minor != tc.minor {
				t.Fatalf("header mismatch: got (%c,%d,%d) want (%c,%d,%d)", pkt.ByteOrder, pkt.Major, pkt.Minor, tc.byteOrder, tc.major, tc.minor)
			}
			if pkt.AuthName != tc.authName || !bytes.Equal(pkt.AuthData, tc.authData) {
				t.Fatalf("auth mismatch: got (%q,%x) want (%q,%x)", pkt.AuthName, pkt.AuthData, tc.authName, tc.authData)
			}
			if r.Len() != len("trailing-x11-req") {
				t.Fatalf("did not consume exact padded setup bytes: remaining=%d", r.Len())
			}
		})
	}
}

func TestReadX11ConnectionSetup_RejectsInvalid(t *testing.T) {
	if _, err := chanconn.ReadX11ConnectionSetup(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil reader: got %v, want ErrInvalidArgument", err)
	}

	badOrder := buildRawX11Setup('X', 11, 0, "", nil)
	if _, err := chanconn.ReadX11ConnectionSetup(bytes.NewReader(badOrder)); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("invalid byte order: got %v, want ErrCorruptData", err)
	}

	var bigName [12]byte
	bigName[0] = 'B'
	binary.BigEndian.PutUint16(bigName[6:8], 257)
	if _, err := chanconn.ReadX11ConnectionSetup(bytes.NewReader(bigName[:])); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("auth name > 256: got %v, want ErrCorruptData", err)
	}

	var bigData [12]byte
	bigData[0] = 'l'
	binary.LittleEndian.PutUint16(bigData[8:10], 4097)
	if _, err := chanconn.ReadX11ConnectionSetup(bytes.NewReader(bigData[:])); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("auth data > 4096: got %v, want ErrCorruptData", err)
	}

	truncated := buildRawX11Setup('l', 11, 0, chanconn.X11AuthProtoMIT, []byte{1, 2, 3, 4})
	if _, err := chanconn.ReadX11ConnectionSetup(bytes.NewReader(truncated[:len(truncated)-1])); err == nil {
		t.Fatal("truncated packet must return error")
	}
}

func TestBuildX11ConnectionSetupPrefix(t *testing.T) {
	orig := chanconn.X11SetupPacket{ByteOrder: 'l', Major: 11, Minor: 0}
	prefix, total := chanconn.BuildX11ConnectionSetupPrefix(orig, chanconn.X11AuthProtoMIT, 16)
	if len(prefix) != 12+18+2 || total != 12+18+2+16 {
		t.Fatalf("unexpected lengths: prefix=%d total=%d", len(prefix), total)
	}
	cookie := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	full := make([]byte, total)
	copy(full, prefix)
	copy(full[len(prefix):], cookie)
	parsed, err := chanconn.ReadX11ConnectionSetup(bytes.NewReader(full))
	if err != nil {
		t.Fatalf("ReadX11ConnectionSetup(rebuilt): %v", err)
	}
	if parsed.ByteOrder != 'l' || parsed.Major != 11 || parsed.Minor != 0 ||
		parsed.AuthName != chanconn.X11AuthProtoMIT || !bytes.Equal(parsed.AuthData, cookie) {
		t.Fatalf("rebuilt packet mismatch: %+v", parsed)
	}

	// Empty auth prefix
	emptyPrefix, emptyTotal := chanconn.BuildX11ConnectionSetupPrefix(chanconn.X11SetupPacket{ByteOrder: 'B', Major: 11, Minor: 0}, "", 0)
	if len(emptyPrefix) != 12 || emptyTotal != 12 {
		t.Fatalf("empty auth lengths: prefix=%d total=%d", len(emptyPrefix), emptyTotal)
	}

	// Invalid inputs fail closed
	if p, n := chanconn.BuildX11ConnectionSetupPrefix(chanconn.X11SetupPacket{ByteOrder: '?'}, "", 0); p != nil || n != 0 {
		t.Fatalf("invalid byteOrder should fail closed: p=%x n=%d", p, n)
	}
	if p, n := chanconn.BuildX11ConnectionSetupPrefix(orig, strings.Repeat("A", 257), 16); p != nil || n != 0 {
		t.Fatalf("oversized proto should fail closed: p=%x n=%d", p, n)
	}
	if p, n := chanconn.BuildX11ConnectionSetupPrefix(orig, chanconn.X11AuthProtoMIT, -1); p != nil || n != 0 {
		t.Fatalf("negative authDataLen should fail closed: p=%x n=%d", p, n)
	}
}

func TestBuildX11SetupFailedReply(t *testing.T) {
	t.Run("LittleEndianAndPadding", func(t *testing.T) {
		reason := "X11 auth failed" // 15 bytes -> 1 pad byte -> 4 words
		reply := chanconn.BuildX11SetupFailedReply('l', 11, 0, reason)
		if len(reply) != 8+16 {
			t.Fatalf("reply len = %d, want 24", len(reply))
		}
		if reply[0] != 0 || reply[1] != byte(len(reason)) {
			t.Fatalf("status/reasonLen = (%d,%d)", reply[0], reply[1])
		}
		if binary.LittleEndian.Uint16(reply[2:4]) != 11 || binary.LittleEndian.Uint16(reply[4:6]) != 0 {
			t.Fatalf("version mismatch in LE reply: %x", reply[2:6])
		}
		if binary.LittleEndian.Uint16(reply[6:8]) != 4 {
			t.Fatalf("additional words = %d, want 4", binary.LittleEndian.Uint16(reply[6:8]))
		}
		if string(reply[8:8+len(reason)]) != reason {
			t.Fatalf("reason = %q, want %q", string(reply[8:8+len(reason)]), reason)
		}
	})

	t.Run("BigEndianAndClamp255", func(t *testing.T) {
		longReason := strings.Repeat("x", 400)
		reply := chanconn.BuildX11SetupFailedReply('B', 11, 2, longReason)
		if reply[0] != 0 || reply[1] != 255 {
			t.Fatalf("status/clampedLen = (%d,%d), want (0,255)", reply[0], reply[1])
		}
		if binary.BigEndian.Uint16(reply[2:4]) != 11 || binary.BigEndian.Uint16(reply[4:6]) != 2 {
			t.Fatalf("version mismatch in BE reply: %x", reply[2:6])
		}
		// 255 bytes + 1 pad = 256 bytes = 64 words
		if binary.BigEndian.Uint16(reply[6:8]) != 64 || len(reply) != 8+256 {
			t.Fatalf("words=%d len=%d, want 64 / 264", binary.BigEndian.Uint16(reply[6:8]), len(reply))
		}
	})
}

func TestParseX11ChannelExtraData(t *testing.T) {
	wire := ssh.Marshal(struct {
		Addr string
		Port uint32
	}{
		Addr: "127.0.0.1\x1b[31m\nfake",
		Port: 54321,
	})
	addr, port, err := chanconn.ParseX11ChannelExtraData(wire)
	if err != nil || port != 54321 {
		t.Fatalf("ParseX11ChannelExtraData: err=%v port=%d addr=%q", err, port, addr)
	}
	if strings.ContainsAny(addr, "\x1b\n") {
		t.Fatalf("originator address was not sanitized: %q", addr)
	}

	if _, _, err := chanconn.ParseX11ChannelExtraData(nil); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("empty extra data = %v, want ErrCorruptData", err)
	}
	if _, _, err := chanconn.ParseX11ChannelExtraData([]byte{0xff}); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("malformed extra data = %v, want ErrCorruptData", err)
	}
}
