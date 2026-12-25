package security

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactInlineSecrets_IdempotenceAndLeakVectors(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		forbidden []string
		required  []string
	}{
		{
			name:      "unquoted_hash_and_bracket",
			in:        "PGPASSWORD=abc#hashSecret1 password=val]bracketSecret2 psql",
			forbidden: []string{"abc", "hashSecret1", "val", "bracketSecret2"},
			required:  []string{"PGPASSWORD=[REDACTED]", "password=[REDACTED]", "psql"},
		},
		{
			name: "wrapper_flags_sudo_env_doas",
			in: "sudo -u root sshpass -p sudoWrapSec1 ssh ops@h && " +
				"env -i redis-cli -a envWrapSec2 ping && " +
				"env -u PATH -- redis-cli --pass envWrapSec3 ping && " +
				"doas -u ops sshpass -p doasWrapSec4 ssh h",
			forbidden: []string{"sudoWrapSec1", "envWrapSec2", "envWrapSec3", "doasWrapSec4"},
			required: []string{
				"sudo -u root sshpass -p [REDACTED]",
				"env -i redis-cli -a [REDACTED]",
				"env -u PATH -- redis-cli --pass [REDACTED]",
				"doas -u ops sshpass -p [REDACTED]",
			},
		},
		{
			name:      "subshell_dash_c_invocations",
			in:        `sh -c 'mysql -pmysqlSubSec1 appdb' && bash -l -c "sudo -u root sshpass -p bashSubSec2 ssh host"`,
			forbidden: []string{"mysqlSubSec1", "bashSubSec2"},
			required:  []string{`sh -c 'mysql -p[REDACTED] appdb'`, `bash -l -c "sudo -u root sshpass -p [REDACTED] ssh host"`},
		},
		{
			name: "subshell_assign_and_nested_quotes",
			in: strings.Join([]string{
				`sh -c 'PASSWORD=subAssignSec1 && echo safe'`,
				`sh -c 'PASSWORD=a'\''nestedTailSec2'\'' && echo safe'`,
				`sh -c 'PASSWORD='\''a'\'' && sshpass -p nestedSshpassSec3 ssh h'`,
				`sh -c 'export '\''PASSWORD=expSec4'\'' && echo safe'`,
				`export 'PASSWORD=a'\''quotedExportSec5' && echo safe`,
				`sh -c PASSWORD=unquotedSubSec6 && timeout -s TERM 30s sshpass -p timeoutSec7 ssh h`,
			}, "\n"),
			forbidden: []string{
				"subAssignSec1", "nestedTailSec2", "nestedSshpassSec3",
				"expSec4", "quotedExportSec5", "unquotedSubSec6", "timeoutSec7",
			},
			required: []string{
				`sh -c 'PASSWORD=[REDACTED] && echo safe'`,
				`sh -c 'PASSWORD=[REDACTED] && sshpass -p [REDACTED] ssh h'`,
				`sh -c 'export '\''PASSWORD=[REDACTED]'\'' && echo safe'`,
				`export 'PASSWORD=[REDACTED]' && echo safe`,
				`sh -c PASSWORD=[REDACTED] && timeout -s TERM 30s sshpass -p [REDACTED] ssh h`,
			},
		},
		{
			name:      "quoted_apostrophes_posix_ps_fish",
			in:        `PASSWORD='a'\''posixTailSec1' && $env:PASSWORD = 'a''psTailSec2' && set -gx PASSWORD 'a\'fishTailSec3' && set -gx TOKEN 'a\\\'fishEscSec4'`,
			forbidden: []string{"posixTailSec1", "psTailSec2", "fishTailSec3", "fishEscSec4"},
			required:  []string{"PASSWORD=[REDACTED]", "$env:PASSWORD = [REDACTED]", "set -gx PASSWORD [REDACTED]", "set -gx TOKEN [REDACTED]"},
		},
		{
			name:      "posix_trailing_backslash_does_not_swallow_next_cmd",
			in:        `PASSWORD='trailSec\' echo SAFE_VISIBLE`,
			forbidden: []string{"trailSec"},
			required:  []string{"PASSWORD=[REDACTED] echo SAFE_VISIBLE"},
		},
		{
			name: "adjacent_quoted_and_unquoted_secret_concat",
			in: strings.Join([]string{
				`PASSWD=''adjTailSec1 && TOKEN="ab"adjTailSec2`,
				`sh -c 'PASSWORD="inSqSec3"' && bash -c "PASSWORD='inDqSec4'"`,
				`'PASSWD='splitSec5 && 'PASSWD=' 'ok' && PWD=0'PWD= 0 && ,"A-Auth=" " " && -u ' -u :' ' '`,
			}, "\n"),
			forbidden: []string{"adjTailSec1", "adjTailSec2", "inSqSec3", "inDqSec4", "splitSec5"},
			required: []string{
				"PASSWD=[REDACTED]",
				"TOKEN=[REDACTED]",
				`sh -c 'PASSWORD=[REDACTED]'`,
				`bash -c "PASSWORD=[REDACTED]"`,
				`'PASSWD='[REDACTED]`,
				`'PASSWD=' 'ok'`,
			},
		},
		{
			name:      "curl_user_quoted_pass_and_empty_user",
			in:        `curl -u user:'curlSqSec1' -u user:"curl Dq Sec2" -u :curlEmptyUserSec3 -u ':'curlSplitSec4 https://api.example.com`,
			forbidden: []string{"curlSqSec1", "curl Dq Sec2", "curlEmptyUserSec3", "curlSplitSec4"},
			required:  []string{"-u user:[REDACTED]", "-u :[REDACTED]", "-u ':'[REDACTED]", "https://api.example.com"},
		},
		{
			name:      "url_at_in_pass_and_empty_user",
			in:        "curl https://user:p@ssSec1@host:8080/p && git clone https://:ghp_emptyUserSec2@github.com/org/repo.git",
			forbidden: []string{"p@ssSec1", "ssSec1", "ghp_emptyUserSec2"},
			required:  []string{"https://user:[REDACTED]@host:8080/p", "https://:[REDACTED]@github.com/org/repo.git"},
		},
		{
			name: "fish_set_csh_setenv_cmd_set_proxy_auth_pgp",
			in: strings.Join([]string{
				"set -gx DB_PASSWORD 'fishSetSec1'; setenv API_TOKEN 'cshSetSec2'",
				`set "PASSWORD=cmd space sec3" && curl -H "Proxy-Authorization: Basic proxyBasicSec4" -H "Proxy_Authorization: Basic proxyUnderSec6" https://x`,
				"-----BEGIN PGP PRIVATE KEY BLOCK-----",
				"pgpBodySecret5",
				"-----END PGP PRIVATE KEY BLOCK-----",
				"-----BEGIN PGP PUBLIC KEY BLOCK-----",
				"PUBLIC_OK",
				"-----END PGP PUBLIC KEY BLOCK-----",
			}, "\n"),
			forbidden: []string{"fishSetSec1", "cshSetSec2", "cmd space sec3", "sec3", "proxyBasicSec4", "proxyUnderSec6", "pgpBodySecret5"},
			required: []string{
				"set -gx DB_PASSWORD [REDACTED]",
				"setenv API_TOKEN [REDACTED]",
				`set "PASSWORD=[REDACTED]"`,
				"Proxy-Authorization: Basic [REDACTED]",
				"Proxy_Authorization: Basic [REDACTED]",
				"[REDACTED_PRIVATE_KEY]",
				"PUBLIC_OK",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			once := RedactInlineSecrets(tc.in)
			for _, f := range tc.forbidden {
				if strings.Contains(once, f) {
					t.Fatalf("plaintext secret leaked %q:\nin:   %s\nonce: %s", f, tc.in, once)
				}
			}
			for _, r := range tc.required {
				if !strings.Contains(once, r) {
					t.Fatalf("missing expected fragment %q:\nin:   %s\nonce: %s", r, tc.in, once)
				}
			}
			twice := RedactInlineSecrets(once)
			if twice != once {
				t.Fatalf("RedactInlineSecrets not idempotent:\nonce:  %s\ntwice: %s", once, twice)
			}
		})
	}

	// Explicit minimal idempotence check for password=foo.
	p1 := RedactInlineSecrets("password=foo")
	p2 := RedactInlineSecrets(p1)
	if p1 != "password=[REDACTED]" || p2 != p1 {
		t.Fatalf("password=foo idempotence failed: p1=%q p2=%q", p1, p2)
	}
}

func TestStripTerminalEscapes_UnicodeSpaceNegativeMaxAndCSIDel(t *testing.T) {
	if got := StripTerminalEscapes("\u3000abc", TerminalStripOptions{CollapseSpaces: true, MaxBytes: 3}); got != "abc" {
		t.Fatalf("ideographic space consumed MaxBytes: got=%q want=%q", got, "abc")
	}
	if got := StripTerminalEscapes("a\u3000\u3000b", TerminalStripOptions{CollapseSpaces: true, MaxBytes: 3}); got != "a b" {
		t.Fatalf("ideographic space collapse mismatch: got=%q want=%q", got, "a b")
	}
	if got := StripTerminalEscapes("hello", TerminalStripOptions{MaxBytes: -1}); got != "" {
		t.Fatalf("negative MaxBytes must fail-closed to empty: got=%q", got)
	}
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"csi_embedded_del", "\x1b[31\x7fmHELLO", "HELLO"},
		{"csi_embedded_c0_nul_bel", "\x1b[31\x00\x07mHELLO", "HELLO"},
		{"csi_can_cancels_seq", "\x1b[31\x18mHELLO", "mHELLO"},
		{"nf_esc_embedded_del", "\x1b(\x7fBHELLO", "HELLO"},
		{"broken_csi_before_utf8_preserved", "\x1b[31中文\n", "中文\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := StripTerminalEscapes(tc.in, TerminalStripOptions{PreserveNewlines: true})
			if got != tc.want || !utf8.ValidString(got) {
				t.Fatalf("StripTerminalEscapes(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func FuzzRedactInlineSecretsIdempotent(f *testing.F) {
	for _, seed := range []string{
		"password=foo",
		"PGPASSWORD=abc#secret",
		`sudo -u root sshpass -p s3cr3t ssh h`,
		`sh -c 'mysql -pSECRET app'`,
		`PASSWORD='a'\''b'`,
		`$env:PASSWORD = 'a''b'`,
		`set -gx PASSWORD 'a\'b'`,
		`set "PASSWORD=a b"`,
		`curl -u user:'SECRET' https://user:p@ss@host:8080/p`,
		`curl -H "Proxy-Authorization: Basic dXNlcjpwYXNz" https://x`,
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret\n-----END PGP PRIVATE KEY BLOCK-----",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := RedactInlineSecrets(s)
		twice := RedactInlineSecrets(once)
		if twice != once {
			t.Fatalf("RedactInlineSecrets not idempotent:\nin:    %q\nonce:  %q\ntwice: %q", s, once, twice)
		}
	})
}

func FuzzStripTerminalEscapesValidAndBounded(f *testing.F) {
	f.Add("\u3000abc", true, 3)
	f.Add("\x1b[31\x7fmHELLO", false, 0)
	f.Add("hello", false, -1)
	f.Add("  \x1b[31m你好\x1b[0m  世界  ", true, 7)
	f.Fuzz(func(t *testing.T, s string, collapse bool, maxBytes int) {
		got := StripTerminalEscapes(s, TerminalStripOptions{CollapseSpaces: collapse, MaxBytes: maxBytes})
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8 output for %q: %q", s, got)
		}
		if maxBytes < 0 && got != "" {
			t.Fatalf("negative MaxBytes=%d returned non-empty %q", maxBytes, got)
		}
		if maxBytes > 0 && len(got) > maxBytes {
			t.Fatalf("output len %d exceeded MaxBytes=%d: %q", len(got), maxBytes, got)
		}
	})
}
