package sftpparse_test

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestParseLine_WindowsBackslashAndEscapes(t *testing.T) {
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	cases := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{
			name: "windows_unquoted_path",
			in:   `put C:\Users\foo /tmp`,
			want: []string{"put", `C:\Users\foo`, "/tmp"},
		},
		{
			name: "windows_trailing_backslash_literal",
			in:   `lcd C:\`,
			want: []string{"lcd", `C:\`},
		},
		{
			name: "windows_relative_backslash",
			in:   `put dir\file.txt /tmp`,
			want: []string{"put", `dir\file.txt`, "/tmp"},
		},
		{
			name: "windows_double_quoted_trailing_backslash_eol",
			in:   `put "C:\test\"`,
			want: []string{"put", `C:\test\`},
		},
		{
			name: "windows_double_quoted_trailing_backslash_before_space",
			in:   `put "C:\Program Files\" /tmp`,
			want: []string{"put", `C:\Program Files\`, "/tmp"},
		},
		{
			name: "windows_double_quoted_internal_backslashes",
			in:   `put "C:\Program Files\app" /tmp`,
			want: []string{"put", `C:\Program Files\app`, "/tmp"},
		},
		{
			name: "windows_double_quoted_escaped_trailing_backslash",
			in:   `put "C:\test\\" /tmp`,
			want: []string{"put", `C:\test\`, "/tmp"},
		},
		{
			name: "double_quoted_embedded_quotes",
			in:   `mv "dir/file \"1\".txt" dir/file\ 2.txt`,
			want: []string{"mv", `dir/file "1".txt`, "dir/file 2.txt"},
		},
		{
			name: "double_quoted_literal_quote_at_end",
			in:   `write /tmp/a "hello\""`,
			want: []string{"write", "/tmp/a", `hello"`},
		},
		{
			name: "double_quoted_escaped_quote_before_space",
			in:   `write /tmp/a "hello \" world"`,
			want: []string{"write", "/tmp/a", `hello " world`},
		},
		{
			name: "double_quoted_file_with_quoted_segment_before_space",
			in:   `get "file \"1\" copy.txt"`,
			want: []string{"get", `file "1" copy.txt`},
		},
		{
			name: "double_quoted_leading_escaped_quote_before_space",
			in:   `get "\" hello"`,
			want: []string{"get", `" hello`},
		},
		{
			name: "windows_double_quoted_drive_root_trailing_backslash",
			in:   `put "C:\" /tmp`,
			want: []string{"put", `C:\`, "/tmp"},
		},
		{
			name: "windows_double_quoted_unc_trailing_backslash_eol",
			in:   `lcd "\\server\share\"`,
			want: []string{"lcd", `\server\share\`},
		},
		{
			name: "windows_double_quoted_escaped_unc_trailing_backslash_space",
			in:   `lcd "\\\\server\share\" /tmp`,
			want: []string{"lcd", `\\server\share\`, "/tmp"},
		},
		{
			name: "windows_double_quoted_drive_with_embedded_quotes",
			in:   `put "C:\dir \"1\" tail"`,
			want: []string{"put", `C:\dir "1" tail`},
		},
		{
			name: "windows_double_quoted_paired_backslash_and_escaped_quote",
			in:   `put "C:\test\\\""`,
			want: []string{"put", `C:\test\"`},
		},
		{
			name:    "windows_double_quoted_triple_backslash_unclosed",
			in:      `put "C:\test\\\"`,
			wantErr: true,
		},
		{
			name: "unquoted_space_escape",
			in:   `get foo\ bar`,
			want: []string{"get", "foo bar"},
		},
		{
			name: "unquoted_glob_meta_escape",
			in:   `rm foo\*bar foo\?baz foo\[1]`,
			want: []string{"rm", "foo*bar", "foo?baz", "foo[1]"},
		},
		{
			name: "unquoted_hash_and_quotes_escape",
			in:   `write /tmp/a \#notcomment a\'b c\"d`,
			want: []string{"write", "/tmp/a", "#notcomment", "a'b", `c"d`},
		},
		{
			name: "unquoted_double_backslash_unc",
			in:   `lcd \\server\share`,
			want: []string{"lcd", `\server\share`},
		},
		{
			name: "unquoted_quad_backslash_unc",
			in:   `lcd \\\\server\share`,
			want: []string{"lcd", `\\server\share`},
		},
		{
			name: "single_quoted_unc_and_backslashes",
			in:   `lcd '\\server\share\dir\'`,
			want: []string{"lcd", `\\server\share\dir\`},
		},
		{
			name:    "unclosed_single",
			in:      `cd 'oops`,
			wantErr: true,
		},
		{
			name:    "unclosed_double",
			in:      `cd "oops`,
			wantErr: true,
		},
		{
			name:    "unclosed_double_trailing_backslash",
			in:      `cd "oops\`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sftpparse.ParseLine(tc.in, errSyntax)
			if tc.wantErr {
				if !errors.Is(err, errSyntax) {
					t.Fatalf("ParseLine(%q) 期望 ErrSyntax，实际 err=%v got=%v", tc.in, err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseLine(%q) 意外错误: %v", tc.in, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ParseLine(%q) = %#v，期望 %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseLineTokensAndFlags(t *testing.T) {
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	assertStructuredTokenCases(t, errSyntax)
	assertTokenFlagParsers(t, errSyntax)
}

func assertStructuredTokenCases(t *testing.T, errSyntax error) {
	t.Helper()
	tokenCases := []struct {
		name     string
		in       string
		wantLit  string
		wantWild bool
		wildIdx  []int
	}{
		{name: "single_quoted_star", in: `rm '*.log'`, wantLit: "*.log", wantWild: false},
		{name: "double_quoted_star", in: `get "a*b.txt"`, wantLit: "a*b.txt", wantWild: false},
		{name: "double_quoted_bracket", in: `ls "file[0].txt"`, wantLit: "file[0].txt", wantWild: false},
		{name: "escaped_star", in: `ls \*.txt`, wantLit: "*.txt", wantWild: false},
		{name: "escaped_backslash_then_wild_star", in: `rm a\\*b`, wantLit: `a\*b`, wantWild: true, wildIdx: []int{2}},
		{name: "triple_backslash_star_literal", in: `rm a\\\*b`, wantLit: `a\*b`, wantWild: false},
		{name: "quad_backslash_then_wild_star", in: `rm a\\\\*b`, wantLit: `a\\*b`, wantWild: true, wildIdx: []int{3}},
		{name: "windows_drive_glob_txt", in: `lls C:\foo\*.txt`, wantLit: `C:\foo\*.txt`, wantWild: true, wildIdx: []int{7}},
		{name: "windows_drive_glob_star", in: `put C:\foo\*`, wantLit: `C:\foo\*`, wantWild: true, wildIdx: []int{7}},
		{name: "windows_drive_root_glob", in: `lls C:\*.txt`, wantLit: `C:\*.txt`, wantWild: true, wildIdx: []int{3}},
		{name: "mixed_quoted_and_wild", in: `ls 'a*b'*.log`, wantLit: "a*b*.log", wantWild: true, wildIdx: []int{3}},
	}
	for _, tc := range tokenCases {
		t.Run(tc.name, func(t *testing.T) {
			toks, err := sftpparse.ParseLineTokens(tc.in, errSyntax)
			if err != nil || len(toks) != 2 {
				t.Fatalf("ParseLineTokens(%q) = (%v, %v)", tc.in, toks, err)
			}
			assertTokenWildMask(t, tc.in, toks[1], tc.wantLit, tc.wantWild, tc.wildIdx)
		})
	}
}

func assertTokenWildMask(t *testing.T, input string, arg sftpparse.ParsedToken, wantLit string, wantWild bool, wildIdx []int) {
	t.Helper()
	if arg.Literal() != wantLit || arg.HasWild() != wantWild {
		t.Fatalf("ParseLineTokens(%q)[1] = (lit=%q wild=%v), want (lit=%q wild=%v)",
			input, arg.Literal(), arg.HasWild(), wantLit, wantWild)
	}
	for i := range []rune(arg.Literal()) {
		if got, want := arg.IsWildAt(i), slices.Contains(wildIdx, i); got != want {
			t.Fatalf("ParseLineTokens(%q)[1].IsWildAt(%d) = %v, want %v", input, i, got, want)
		}
	}
}

func assertTokenFlagParsers(t *testing.T, errSyntax error) {
	t.Helper()
	toksLS, err := sftpparse.ParseLineTokens(`-lah a.txt b -- -c`, errSyntax)
	if err != nil {
		t.Fatalf("ParseLineTokens(ls): %v", err)
	}
	lf, err := sftpparse.ParseListFlags("ls", toksLS, errSyntax)
	if err != nil || !lf.Long || !lf.ShowAll || !lf.Human || !slices.Equal(sftpparse.TokenLiterals(lf.Paths), []string{"a.txt", "b", "-c"}) {
		t.Fatalf("ParseListFlags = (%+v, %v)", lf, err)
	}
	toksRM, err := sftpparse.ParseLineTokens(`-rf -- -weird`, errSyntax)
	if err != nil {
		t.Fatalf("ParseLineTokens(rm): %v", err)
	}
	rec, force, nc, pres, pos, err := sftpparse.ParseOpFlags("rm", true, true, false, false, toksRM, errSyntax)
	if err != nil || !rec || !force || nc || pres || !slices.Equal(sftpparse.TokenLiterals(pos), []string{"-weird"}) {
		t.Fatalf("ParseOpFlags(rm -rf) = (%v,%v,%v,%v,%v,%v)", rec, force, nc, pres, pos, err)
	}
	toksPut, err := sftpparse.ParseLineTokens(`-rfp --resume a b`, errSyntax)
	if err != nil {
		t.Fatalf("ParseLineTokens(put): %v", err)
	}
	tf, err := sftpparse.ParseTransferFlags("put", toksPut, false, false, errSyntax)
	if err != nil || !tf.Recursive || !tf.Force || !tf.Preserve || !tf.Resume || !slices.Equal(sftpparse.TokenLiterals(tf.Args), []string{"a", "b"}) {
		t.Fatalf("ParseTransferFlags = (%+v, %v)", tf, err)
	}
	assertTransferSymlinkAllowedNarrowing(t, errSyntax)
	assertWriteShortClustersAndLocalPathFlavor(t, errSyntax)
}

func assertTransferSymlinkAllowedNarrowing(t *testing.T, errSyntax error) {
	t.Helper()
	cases := []struct {
		name       string
		cmd        string
		line       string
		defaultRec bool
		scoped     bool
		wantAllow  string
		forbid     string
	}{
		{"put_rec_after_bogus", "put", "--symlink-policy bogus -r a b", false, false, "(expected: reject|skip)", "follow_operator_source"},
		{"put_rec_before_bogus", "put", "-r --symlink-policy=bogus a b", false, false, "(expected: reject|skip)", "follow_operator_source"},
		{"put_default_rec", "put", "--symlink-policy bogus a b", true, false, "(expected: reject|skip)", "follow_operator_source"},
		{"put_scoped", "put", "--symlink-policy bogus a b", false, true, "(expected: reject|skip)", "follow_operator_source"},
		{"put_single", "put", "--symlink-policy bogus a b", false, false, "(expected: reject|skip|follow_operator_source)", "contained_relative"},
		{"get_bogus", "get", "--symlink-policy bogus a b", false, false, "(expected: reject|skip|follow|contained_relative)", "follow_operator_source"},
	}
	for _, tc := range cases {
		toks, err := sftpparse.ParseLineTokens(tc.line, errSyntax)
		if err != nil {
			t.Fatalf("%s ParseLineTokens: %v", tc.name, err)
		}
		_, err = sftpparse.ParseTransferFlags(tc.cmd, toks, tc.defaultRec, tc.scoped, errSyntax)
		if !errors.Is(err, errSyntax) {
			t.Fatalf("%s 期望 ErrSyntax，实际=%v", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.wantAllow) || strings.Contains(err.Error(), tc.forbid) {
			t.Fatalf("%s allowed 列表失配: err=%q want=%q forbid=%q", tc.name, err.Error(), tc.wantAllow, tc.forbid)
		}
	}
}

func assertWriteShortClustersAndLocalPathFlavor(t *testing.T, errSyntax error) {
	t.Helper()
	f, nc, p, pos, err := sftpparse.ParseWriteArgs([]string{"-fp", "/tmp/a.txt", "body"}, errSyntax)
	if err != nil || !f || nc || !p || !slices.Equal(pos, []string{"/tmp/a.txt", "body"}) {
		t.Fatalf("ParseWriteArgs(-fp) = (%v,%v,%v,%v,%v)", f, nc, p, pos, err)
	}
	f, nc, p, pos, err = sftpparse.ParseWriteArgs([]string{"-np", "/tmp/b.txt", "body"}, errSyntax)
	if err != nil || f || !nc || !p || !slices.Equal(pos, []string{"/tmp/b.txt", "body"}) {
		t.Fatalf("ParseWriteArgs(-np) = (%v,%v,%v,%v,%v)", f, nc, p, pos, err)
	}
	if _, _, _, _, err := sftpparse.ParseWriteArgs([]string{"-fn", "/tmp/c.txt", "body"}, errSyntax); !errors.Is(err, errSyntax) {
		t.Fatalf("ParseWriteArgs(-fn) 期望冲突 ErrSyntax，实际=%v", err)
	}
	if _, _, _, _, err := sftpparse.ParseWriteArgs([]string{"-fx", "/tmp/c.txt", "body"}, errSyntax); !errors.Is(err, errSyntax) {
		t.Fatalf("ParseWriteArgs(-fx) 期望未知选项 ErrSyntax，实际=%v", err)
	}

	dotDir, err := pathalg.ParseLocalDir(".")
	if err != nil {
		t.Fatalf("ParseLocalDir(.): %v", err)
	}
	rebuiltCommon, err := sftpparse.RebuildLocalDir(dotDir, []string{"alpha", "sub"})
	if err != nil || rebuiltCommon.String() != "alpha/sub" || !slices.Equal(sftpparse.LocalDirSegments(rebuiltCommon), []string{"alpha", "sub"}) {
		t.Fatalf("RebuildLocalDir/LocalDirSegments(alpha/sub) 失配: rebuilt=%v segs=%v err=%v", rebuiltCommon, sftpparse.LocalDirSegments(rebuiltCommon), err)
	}

	if runtime.GOOS != "windows" {
		rebuilt, rErr := sftpparse.RebuildLocalDir(dotDir, []string{"a:b", "sub"})
		if rErr != nil || rebuilt.String() != "./a:b/sub" || !slices.Equal(sftpparse.LocalDirSegments(rebuilt), []string{"a:b", "sub"}) {
			t.Fatalf("RebuildLocalDir/LocalDirSegments(./a:b/sub) 失配: rebuilt=%v segs=%v err=%v", rebuilt, sftpparse.LocalDirSegments(rebuilt), rErr)
		}
		segs, wErr := sftpparse.WalkContainedRelSegments(nil, "sub/sddm-:0-geZqbR/CON", errSyntax)
		if wErr != nil || !slices.Equal(segs, []string{"sub", "sddm-:0-geZqbR", "CON"}) {
			t.Fatalf("Unix WalkContainedRelSegments(POSIX names) = (%v, %v)", segs, wErr)
		}
	} else if _, rErr := sftpparse.RebuildLocalDir(dotDir, []string{"a:b", "sub"}); !errors.Is(rErr, pathalg.ErrInvalidLocalDir) {
		t.Fatalf("Windows RebuildLocalDir(./a:b/sub) 期望 ErrInvalidLocalDir，实际=%v", rErr)
	}
}
