package wirecodec_test

import (
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"io/fs"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestFormatFileMode(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name      string
		mode      fs.FileMode
		wantOctal string
		wantHuman string
	}{
		{"regular_0644", 0o644, "0644", fs.FileMode(0o644).String()},
		{"exec_0755", 0o755, "0755", fs.FileMode(0o755).String()},
		{"dir_0755", fs.ModeDir | 0o755, "0755", (fs.ModeDir | 0o755).String()},
		{"sticky_dir_1777", fs.ModeDir | fs.ModeSticky | 0o777, "1777", (fs.ModeDir | fs.ModeSticky | 0o777).String()},
		{"setuid_4755", fs.ModeSetuid | 0o755, "4755", (fs.ModeSetuid | 0o755).String()},
		{"setgid_2750", fs.ModeDir | fs.ModeSetgid | 0o750, "2750", (fs.ModeDir | fs.ModeSetgid | 0o750).String()},
		{"all_special_7777", fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o777, "7777", (fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o777).String()},
		{"zero_0000", 0, "0000", fs.FileMode(0).String()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			octal, human := wirecodec.FormatFileMode(tc.mode)
			if octal != tc.wantOctal || human != tc.wantHuman {
				t.Fatalf("FormatFileMode(%v) = (%q, %q), want (%q, %q)", tc.mode, octal, human, tc.wantOctal, tc.wantHuman)
			}
		})
	}
}

func TestParsePermOrOctal(t *testing.T) {
	defer goleak.VerifyNone(t)
	noneOct := algebraic.None[string]()

	if got, err := wirecodec.ParsePermOrOctal(algebraic.None[uint32](), noneOct); err != nil || got.IsSome() {
		t.Fatalf("均缺省期望 None，实际 got=%v err=%v", got, err)
	}

	validCases := []struct {
		name  string
		perm  algebraic.Option[uint32]
		octal algebraic.Option[string]
		want  fs.FileMode
	}{
		{"int_644", algebraic.Some(uint32(0o644)), noneOct, 0o644},
		{"int_min", algebraic.Some(uint32(1)), noneOct, 0o001},
		{"int_max", algebraic.Some(uint32(0o777)), noneOct, 0o777},
		{"octal_0644", algebraic.None[uint32](), algebraic.Some("0644"), 0o644},
		{"octal_644", algebraic.None[uint32](), algebraic.Some("644"), 0o644},
		{"octal_0755", algebraic.None[uint32](), algebraic.Some("0755"), 0o755},
		{"octal_755", algebraic.None[uint32](), algebraic.Some("755"), 0o755},
		{"octal_0001", algebraic.None[uint32](), algebraic.Some("0001"), 0o001},
		{"octal_001", algebraic.None[uint32](), algebraic.Some("001"), 0o001},
		{"octal_0777", algebraic.None[uint32](), algebraic.Some("0777"), 0o777},
		{"octal_777", algebraic.None[uint32](), algebraic.Some("777"), 0o777},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := wirecodec.ParsePermOrOctal(tc.perm, tc.octal)
			if err != nil {
				t.Fatalf("期望合法，实际错误: %v", err)
			}
			v, ok := got.Get()
			if !ok || v != tc.want {
				t.Fatalf("解析结果失配: got=(%v,%v) want=%04o", v, ok, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name  string
		perm  algebraic.Option[uint32]
		octal algebraic.Option[string]
	}{
		{"mutually_exclusive", algebraic.Some(uint32(0o644)), algebraic.Some("0644")},
		{"mutually_exclusive_zero_perm", algebraic.Some(uint32(0)), algebraic.Some("0644")},
		{"mutually_exclusive_empty_octal", algebraic.Some(uint32(0o644)), algebraic.Some("")},
		{"explicit_empty_octal", algebraic.None[uint32](), algebraic.Some("")},
		{"int_zero", algebraic.Some(uint32(0)), noneOct},
		{"int_over_777", algebraic.Some(uint32(0o1000)), noneOct},
		{"octal_000", algebraic.None[uint32](), algebraic.Some("000")},
		{"octal_0000", algebraic.None[uint32](), algebraic.Some("0000")},
		{"octal_1777", algebraic.None[uint32](), algebraic.Some("1777")},
		{"octal_0888", algebraic.None[uint32](), algebraic.Some("0888")},
		{"octal_plus_sign", algebraic.None[uint32](), algebraic.Some("+644")},
		{"octal_minus_sign", algebraic.None[uint32](), algebraic.Some("-644")},
		{"octal_0o_prefix", algebraic.None[uint32](), algebraic.Some("0o644")},
		{"octal_0x_prefix", algebraic.None[uint32](), algebraic.Some("0x64")},
		{"octal_whitespace", algebraic.None[uint32](), algebraic.Some(" 644")},
		{"octal_too_short", algebraic.None[uint32](), algebraic.Some("64")},
		{"octal_too_long", algebraic.None[uint32](), algebraic.Some("00644")},
		{"octal_underscore", algebraic.None[uint32](), algebraic.Some("0_64")},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := wirecodec.ParsePermOrOctal(tc.perm, tc.octal); !errors.Is(err, protocol.ErrInvalidParams) || got.IsSome() {
				t.Fatalf("非法权限期望 ErrInvalidParams，实际 got=%v err=%v", got, err)
			}
		})
	}
}

func TestEncodeFileReadResult_SingleRepresentationAndRawB64(t *testing.T) {
	defer goleak.VerifyNone(t)
	rp, _ := pathalg.ParseRemotePath("/work/a.txt")
	anc, _ := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 1, 2)
	st, _ := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: rp, Size: 12, Mode: 0o644, ModTime: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), Anchor: anc,
	})
	rawUTF8 := []byte("line1\nline2\nline3\n")
	dig := security.DigestBytes(rawUTF8)

	res1, err := wirecodec.EncodeFileReadResult(st, dig, rawUTF8, 2, 3, true, true, false)
	if err != nil {
		t.Fatalf("EncodeFileReadResult UTF-8: %v", err)
	}
	var m1 map[string]any
	if err := jsonv2.Unmarshal(res1.StructuredContent, &m1); err != nil {
		t.Fatalf("Unmarshal m1: %v", err)
	}
	if _, hasB64 := m1["content_b64"]; hasB64 {
		t.Fatalf("UTF-8 且未传 include_b64 时必须省略 content_b64: %+v", m1)
	}
	if m1["is_utf8"] != true || m1["content"] != "2: line2\n3: line3" {
		t.Fatalf("UTF-8 切片结果失配: %+v", m1)
	}

	res2, err := wirecodec.EncodeFileReadResult(st, dig, rawUTF8, 2, 3, true, true, true)
	if err != nil {
		t.Fatalf("EncodeFileReadResult include_b64: %v", err)
	}
	var m2 map[string]any
	if err := jsonv2.Unmarshal(res2.StructuredContent, &m2); err != nil {
		t.Fatalf("Unmarshal m2: %v", err)
	}
	wantB64 := base64.StdEncoding.EncodeToString(rawUTF8)
	if m2["content_b64"] != wantB64 {
		t.Fatalf("include_b64 必须返回原始未加行号字节的 Base64: got=%v want=%q", m2["content_b64"], wantB64)
	}

	rawBin := []byte{0x00, 0xff, 0xfe, 0x01}
	res3, err := wirecodec.EncodeFileReadResult(st, security.DigestBytes(rawBin), rawBin, 0, 0, false, false, false)
	if err != nil {
		t.Fatalf("EncodeFileReadResult binary: %v", err)
	}
	var m3 map[string]any
	if err := jsonv2.Unmarshal(res3.StructuredContent, &m3); err != nil {
		t.Fatalf("Unmarshal m3: %v", err)
	}
	if m3["is_utf8"] != false || m3["content_b64"] != base64.StdEncoding.EncodeToString(rawBin) {
		t.Fatalf("二进制读取结果失配: %+v", m3)
	}
	if _, hasContent := m3["content"]; hasContent {
		t.Fatalf("二进制读取应省略 content: %+v", m3)
	}
}

func TestEncodeFileStatAndListAndGUISessions(t *testing.T) {
	defer goleak.VerifyNone(t)
	rp, _ := pathalg.ParseRemotePath("/tmp/dir")
	anc, _ := ports.NewRemoteFileAnchor(ports.RemoteFileDir, false, 0, 0)
	st, _ := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: rp, Size: 4096, Mode: fs.ModeDir | fs.ModeSticky | 0o777, Anchor: anc,
	})
	statRes, err := wirecodec.EncodeFileStatResult(st)
	if err != nil {
		t.Fatalf("EncodeFileStatResult: %v", err)
	}
	var statMap map[string]any
	if err := jsonv2.Unmarshal(statRes.StructuredContent, &statMap); err != nil {
		t.Fatalf("Unmarshal stat: %v", err)
	}
	inner, _ := statMap["stat"].(map[string]any)
	if inner["mode_octal"] != "1777" || inner["mode_str"] != (fs.ModeDir|fs.ModeSticky|0o777).String() || inner["mode"] != float64(uint32(fs.ModeDir|fs.ModeSticky|0o777)) {
		t.Fatalf("file stat 可读权限投影失配: %+v", inner)
	}

	nm, _ := pathalg.ParseRemoteName("script.sh")
	entry, _ := ports.NewRemoteDirEntry(ports.RemoteDirEntrySpec{
		Name: nm, FileType: ports.RemoteFileRegular, Size: 100, Mode: 0o755,
	})
	listRes, err := wirecodec.EncodeFileListResult(rp, []ports.RemoteDirEntry{entry})
	if err != nil {
		t.Fatalf("EncodeFileListResult: %v", err)
	}
	var listMap map[string]any
	if err := jsonv2.Unmarshal(listRes.StructuredContent, &listMap); err != nil {
		t.Fatalf("Unmarshal list: %v", err)
	}
	entries, _ := listMap["entries"].([]any)
	first, _ := entries[0].(map[string]any)
	if first["mode_octal"] != "0755" || first["mode_str"] != "-rwxr-xr-x" || first["mode"] != float64(0o755) {
		t.Fatalf("file list 条目可读权限投影失配: %+v", first)
	}

	guiRes, err := wirecodec.EncodeGUISessionListResult([]wirecodec.GUISessionItem{
		{HandleToken: "tok-b", Target: "n2", SessionKind: "vnc", DisplayNum: 2, BoundAddr: "127.0.0.1:5902", RemoteTarget: "127.0.0.1:5902"},
		{HandleToken: "tok-a", Target: "n1", SessionKind: "x11", DisplayNum: 1, BoundAddr: "127.0.0.1:6001", RemoteTarget: "127.0.0.1:6001"},
	})
	if err != nil {
		t.Fatalf("EncodeGUISessionListResult: %v", err)
	}
	var guiMap map[string]any
	if err := jsonv2.Unmarshal(guiRes.StructuredContent, &guiMap); err != nil {
		t.Fatalf("Unmarshal gui list: %v", err)
	}
	sessions, _ := guiMap["sessions"].([]any)
	if len(sessions) != 2 || sessions[0].(map[string]any)["handle_token"] != "tok-a" {
		t.Fatalf("gui list_sessions 排序或字段失配: %+v", guiMap)
	}
}
