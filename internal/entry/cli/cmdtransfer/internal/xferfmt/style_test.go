package xferfmt

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestSFTPEntryNameRole_AllFileTypes(t *testing.T) {
	cases := []struct {
		name string
		ft   engine.RemoteFileType
		perm fs.FileMode
		want termstyle.Role
	}{
		{"dir", engine.RemoteFileDir, 0o755, termstyle.RoleDir},
		{"symlink", engine.RemoteFileSymlink, 0o777, termstyle.RoleSymlink},
		{"exec_owner", engine.RemoteFileRegular, 0o700, termstyle.RoleExecutable},
		{"exec_group", engine.RemoteFileRegular, 0o610, termstyle.RoleExecutable},
		{"exec_other", engine.RemoteFileRegular, 0o601, termstyle.RoleExecutable},
		{"regular_non_exec", engine.RemoteFileRegular, 0o644, termstyle.RoleNone},
		{"other_special", engine.RemoteFileOther, 0o600, termstyle.RoleSpecial},
		{"invalid_zero", engine.RemoteFileTypeInvalid, 0o755, termstyle.RoleNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SFTPEntryNameRole(tc.ft, tc.perm); got != tc.want {
				t.Fatalf("SFTPEntryNameRole(%v, %04o) = %v, want %v", tc.ft, tc.perm, got, tc.want)
			}
		})
	}
}

func TestFormatSFTPLSEntryLine_ColorAlignmentAndSanitize(t *testing.T) {
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()
	ts := time.Date(2026, 6, 15, 8, 30, 0, 0, time.UTC)

	entries := []struct {
		entry engine.RemoteDirEntry
		want  string
	}{
		{mustTestDirEntry(t, "etc", "dir", 4096, 0o755, ts), st.Dir("etc")},
		{mustTestDirEntry(t, "run.sh", "regular", 128, 0o755, ts), st.Executable("run.sh")},
		{mustTestDirEntry(t, "current", "symlink", 12, 0o777, time.Time{}), st.Symlink("current")},
		{mustTestDirEntry(t, "readme.md", "regular", 64, 0o644, ts), "readme.md"},
		{mustTestDirEntry(t, "pipe0", "other", 0, 0o600, time.Time{}), st.Special("pipe0")},
	}

	const expectedPrefixCols = 8 + 1 + 10 + 1 + 4 + 1 + 16 + 1
	for _, tc := range entries {
		plain := FormatSFTPLSEntryLine(tc.entry, disabled)
		colored := FormatSFTPLSEntryLine(tc.entry, st)
		if strings.Contains(plain, "\x1b") {
			t.Fatalf("禁用着色时不得包含 ANSI 序列: %q", plain)
		}
		if !strings.HasSuffix(colored, tc.want) {
			t.Fatalf("彩色文件名角色不匹配: got=%q wantSuffix=%q", colored, tc.want)
		}
		if termkit.SanitizeDisplay(colored) != plain {
			t.Fatalf("彩色行剥离 ANSI 后须与纯文本一致:\nstripped=%q\nplain=%q", termkit.SanitizeDisplay(colored), plain)
		}
		prefix := strings.TrimSuffix(colored, tc.want)
		if vis := termkit.VisibleWidth(prefix); vis != expectedPrefixCols {
			t.Fatalf("列对齐可见宽度失配: got=%d want=%d prefix=%q", vis, expectedPrefixCols, prefix)
		}
	}
}

func TestStyleHelpers_CardLabelsBadgeAndPaintParam(t *testing.T) {
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	cardEN := "path: /tmp/a\ntype: regular\nmtime: 2026-06-15 16:30:45 +0800"
	if got := StyleCardLabels(cardEN, disabled, termstyle.RoleLabel); got != cardEN {
		t.Fatalf("禁用态 StyleCardLabels 应原样返回: %q", got)
	}
	coloredEN := StyleCardLabels(cardEN, st, termstyle.RoleLabel)
	for _, want := range []string{st.Label("path:") + " /tmp/a", st.Label("type:") + " regular", st.Label("mtime:") + " 2026-06-15 16:30:45 +0800"} {
		if !strings.Contains(coloredEN, want) {
			t.Fatalf("英文卡片标签着色缺失 %q: %q", want, coloredEN)
		}
	}

	cardZH := "路径：/tmp/a\n修改时间：2026-06-15 16:30:45 +0800"
	coloredZH := StyleCardLabels(cardZH, st, termstyle.RoleLabel)
	if !strings.Contains(coloredZH, st.Label("路径：")+"/tmp/a") || !strings.Contains(coloredZH, st.Label("修改时间：")+"2026-06-15") {
		t.Fatalf("中文全角冒号卡片标签着色失败: %q", coloredZH)
	}

	evil := "\x1b[31mred\x1b]0;pwn\x07" + strings.Repeat("a", 5000)
	painted := PaintParam(st, termstyle.RoleAccent, evil)
	if strings.Contains(painted, "\x1b[31m") || strings.Contains(painted, "\x1b]0;") {
		t.Fatalf("PaintParam 未剥离恶意注入序列: %q", painted[:min(len(painted), 64)])
	}
	if !strings.HasSuffix(painted, "\x1b[0m") {
		t.Fatalf("PaintParam 超长输入不得撕裂末尾复位序列")
	}

	badge := StyleLeadingBracketBadge("  [ok] web: done", st, termstyle.RoleSuccess)
	if badge != "  "+st.Success("[ok]")+" web: done" {
		t.Fatalf("StyleLeadingBracketBadge 失配: %q", badge)
	}
}

func TestPaintParam_SanitizeBeforeTruncateAndBoundStr(t *testing.T) {
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	oscPayload := "\x1b]0;" + strings.Repeat("A", 4200) + "\x07real error message"
	gotDisabled := PaintParam(disabled, termstyle.RoleError, oscPayload)
	if gotDisabled != "real error message" {
		t.Fatalf("禁用态 PaintParam 须剥离超长前导 OSC 并保留正文: got=%q", gotDisabled)
	}
	gotEnabled := PaintParam(st, termstyle.RoleError, oscPayload)
	wantEnabled := st.Error("real error message")
	if gotEnabled != wantEnabled {
		t.Fatalf("启用态 PaintParam 须先净化再截断并包裹正文: got=%q want=%q", gotEnabled, wantEnabled)
	}
	if !strings.HasPrefix(gotEnabled, "\x1b[") || !strings.HasSuffix(gotEnabled, "\x1b[0m") {
		t.Fatalf("启用态 PaintParam 须含完整 SGR 包裹与 \\x1b[0m 复位后缀: got=%q", gotEnabled)
	}
	if stripped := termkit.SanitizeDisplay(gotEnabled); stripped != gotDisabled {
		t.Fatalf("PaintParam 启禁双态剥离 SGR 后须完全一致: stripped=%q disabled=%q", stripped, gotDisabled)
	}

	plainLong := strings.Repeat("a", 4200)
	for _, role := range []termstyle.Role{termstyle.RoleError, termstyle.RoleAccent, termstyle.RoleMatchSel} {
		painted := PaintParam(st, role, plainLong)
		stripped := termkit.SanitizeDisplay(painted)
		if len(stripped) != termstyle.MaxBoundedParamBytes {
			t.Fatalf("role=%v 启用态超长纯文本须截断至 MaxBoundedParamBytes(%d): got=%d", role, termstyle.MaxBoundedParamBytes, len(stripped))
		}
		if !strings.HasSuffix(painted, "\x1b[0m") {
			t.Fatalf("role=%v 启用态超长纯文本须以 \\x1b[0m 闭合", role)
		}
		boundVal, ok := i18n.BoundStr("err", painted).StringVal()
		if !ok {
			t.Fatalf("role=%v i18n.BoundStr 应返回有效字符串参数", role)
		}
		if boundVal != painted || !strings.HasSuffix(boundVal, "\x1b[0m") {
			t.Fatalf("role=%v 经 i18n.BoundStr 后不得截断或撕裂尾部 \\x1b[0m: len(bound)=%d len(painted)=%d", role, len(boundVal), len(painted))
		}
	}
}

func TestStyleArrowSplit_EnabledDisabledSymmetry(t *testing.T) {
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	lineWithEvil := "downloaded 1 file(s), 512 B -> /tmp/\x1b]0;pwn\x07\x1b[31mfile.txt"
	plain := StyleArrowSplit(lineWithEvil, disabled, termstyle.RoleSuccess, termstyle.RoleAccent)
	colored := StyleArrowSplit(lineWithEvil, st, termstyle.RoleSuccess, termstyle.RoleAccent)
	const wantPlain = "downloaded 1 file(s), 512 B -> /tmp/file.txt"
	if plain != wantPlain {
		t.Fatalf("禁用态 StyleArrowSplit 须净化右侧转义序列: got=%q want=%q", plain, wantPlain)
	}
	wantColored := st.Success("downloaded 1 file(s), 512 B") + " -> " + st.Accent("/tmp/file.txt")
	if colored != wantColored {
		t.Fatalf("启用态 StyleArrowSplit 失配: got=%q want=%q", colored, wantColored)
	}
	if termkit.SanitizeDisplay(colored) != plain {
		t.Fatalf("StyleArrowSplit 启禁双态剥离 ANSI 后须一致: stripped=%q plain=%q", termkit.SanitizeDisplay(colored), plain)
	}

	noArrow := "plain \x1b]0;pwn\x07text"
	plainNoArrow := StyleArrowSplit(noArrow, disabled, termstyle.RoleSuccess, termstyle.RoleAccent)
	coloredNoArrow := StyleArrowSplit(noArrow, st, termstyle.RoleSuccess, termstyle.RoleAccent)
	if plainNoArrow != "plain text" {
		t.Fatalf("无分隔符禁用态 StyleArrowSplit 须净化整行: got=%q", plainNoArrow)
	}
	if coloredNoArrow != st.Success("plain text") {
		t.Fatalf("无分隔符启用态 StyleArrowSplit 失配: got=%q", coloredNoArrow)
	}
	if termkit.SanitizeDisplay(coloredNoArrow) != plainNoArrow {
		t.Fatalf("无分隔符 StyleArrowSplit 启禁双态剥离 ANSI 后须一致: stripped=%q plain=%q", termkit.SanitizeDisplay(coloredNoArrow), plainNoArrow)
	}
}

func mustTestDirEntry(t *testing.T, name, fileType string, size int64, mode fs.FileMode, mod time.Time) engine.RemoteDirEntry {
	t.Helper()
	var raw string
	if mod.IsZero() {
		raw = fmt.Sprintf(`{"name":%q,"file_type":%q,"size":%d,"mode":%d}`, name, fileType, size, uint32(mode))
	} else {
		raw = fmt.Sprintf(`{"name":%q,"file_type":%q,"size":%d,"mode":%d,"mod_time":%q}`, name, fileType, size, uint32(mode), mod.UTC().Format(time.RFC3339))
	}
	var e engine.RemoteDirEntry
	if err := jsonv2.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatalf("Unmarshal RemoteDirEntry(%s): %v", raw, err)
	}
	return e
}
