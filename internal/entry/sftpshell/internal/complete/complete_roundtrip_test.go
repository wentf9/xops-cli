package complete_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestFormatToken_ParseLineRoundTripProperty(t *testing.T) {
	defer goleak.VerifyNone(t)

	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	samples := []string{
		`simple`,
		`hello world`,
		`hello " world`,
		`" hello`,
		`file "1" copy.txt`,
		`file "1" "2" .txt`,
		`a'b"c`,
		`'''`,
		`"""`,
		`\`,
		`\\`,
		`\\\`,
		`\\\\`,
		`trailing\`,
		`trailing\\`,
		`C:\`,
		`C:\test\`,
		`C:\Program Files\`,
		`C:\Program Files\app.exe`,
		`C:\dir "1" tail`,
		`C:\test\"`,
		`C:" foo`,
		`C:"`,
		`\srv" foo`,
		`\\srv\share\`,
		`\\srv\share\dir\`,
		`\\srv\share" x`,
		`\\srv\share "1" x`,
		`\\srv\share\ " a`,
		`\\srv\share\" a`,
		`#hash`,
		`foo#bar`,
		`glob*?[a]`,
		`*.log`,
		`a*b.txt`,
		`file[0].txt`,
		`a\*b`,
		`a\\*b`,
		`C:*`,
		`C:?`,
		`C:[`,
		`C: *`,
		`C: a*.txt`,
		"C:\t*.txt",
		`C:#*`,
		`C:'?`,
		`C:"[a]`,
		`C:\*`,
		`C:\*.txt`,
		`C:\foo\*`,
		`C:\foo\*.txt`,
		`C:\\*`,
		`C:\\foo\\*`,
		`C:\\foo\\*.txt`,
		"tab\there",
		"中文 \"引号\" 路径\\",
	}

	quotes := []rune{0, '\'', '"'}
	for _, raw := range samples {
		for _, q := range quotes {
			formatted := complete.FormatToken(raw, q, true)
			toks, err := sftpparse.ParseLineTokens(formatted, errSyntax)
			if err != nil || len(toks) != 1 || toks[0].Literal() != raw || toks[0].HasWild() {
				t.Fatalf("FormatToken/ParseLineTokens 往返不对称或误触 glob: raw=%q quote=%q formatted=%q toks=%#v err=%v", raw, q, formatted, toks, err)
			}
		}
	}
	assertWindowsDrivePrefixBoundaries(t, errSyntax)
}

func assertWindowsDrivePrefixBoundaries(t *testing.T, errSyntax error) {
	t.Helper()
	for _, tc := range []struct {
		in      string
		wantLit string
		wildIdx int
	}{
		{in: `C:\foo\*.txt`, wantLit: `C:\foo\*.txt`, wildIdx: 7},
		{in: `C:\*.txt`, wantLit: `C:\*.txt`, wildIdx: 3},
		{in: `C:\foo\*`, wantLit: `C:\foo\*`, wildIdx: 7},
	} {
		toks, err := sftpparse.ParseLineTokens(tc.in, errSyntax)
		if err != nil || len(toks) != 1 || toks[0].Literal() != tc.wantLit || !toks[0].HasWild() || !toks[0].IsWildAt(tc.wildIdx) {
			t.Fatalf("Windows 盘符通配展开失配: in=%q toks=%#v err=%v", tc.in, toks, err)
		}
	}
	for _, rejected := range []string{`C:\ *`, "C:\\\t*", `C:\#*`, `C:\'?`, `C:\"[a]`, `C:\\*`} {
		if complete.IsUnquotedWindowsDrivePrefix([]rune(rejected), 0) {
			t.Fatalf("IsUnquotedWindowsDrivePrefix(%q) 应返回 false", rejected)
		}
	}
}

func TestCompleter_DoubleQuoteCursorBoundaryAndInlineComment(t *testing.T) {
	defer goleak.VerifyNone(t)

	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	c := complete.New(complete.Config{
		Commands: []string{"get", "ls"},
		ListRemote: func(_ context.Context, _ string) ([]complete.Entry, error) {
			return []complete.Entry{
				{Name: `file "1" copy.txt`},
				{Name: `say "hi".log`},
				{Name: `foo#bar.txt`},
				{Name: `alpha.txt`},
			}, nil
		},
	})
	ctx := context.Background()

	rFile := c.Complete(ctx, []rune(`get "file`), len(`get "file`))
	if !rFile.SingleExact || rFile.Replacement != `"file \"1\" copy.txt"` {
		t.Fatalf("双引号含引号文件名补全异常: %+v", rFile)
	}
	parsed, err := sftpparse.ParseLine("get "+rFile.Replacement, errSyntax)
	if err != nil || !slices.Equal(parsed, []string{"get", `file "1" copy.txt`}) {
		t.Fatalf("补全结果 ParseLine 往返失败: line=%q parsed=%#v err=%v", "get "+rFile.Replacement, parsed, err)
	}

	lineEsc := `get "say \"`
	rEsc := c.Complete(ctx, []rune(lineEsc), len(lineEsc))
	if !rEsc.SingleExact || rEsc.Replacement != `"say \"hi\".log"` {
		t.Fatalf("光标在 \\\" 边界处误退出双引号态: %+v", rEsc)
	}

	if rComment := c.Complete(ctx, []rune("ls #al"), len("ls #al")); len(rComment.Candidates) != 0 {
		t.Fatalf("token 外 # 注释不应产出补全候选: %+v", rComment)
	}
	if rLeadComment := c.Complete(ctx, []rune("#ls"), len("#ls")); len(rLeadComment.Candidates) != 0 {
		t.Fatalf("行首 # 注释不应产出命令补全: %+v", rLeadComment)
	}
	rInTokHash := c.Complete(ctx, []rune("ls foo#b"), len("ls foo#b"))
	if !rInTokHash.SingleExact || rInTokHash.Replacement != `foo\#bar.txt` {
		t.Fatalf("token 内 # 应正常补全并转义: %+v", rInTokHash)
	}

	rTrail := c.Complete(ctx, []rune("ls "), len("ls "))
	if rTrail.ReplaceStart != 3 || rTrail.ReplaceEnd != 3 || len(rTrail.Candidates) == 0 {
		t.Fatalf("尾随空格空前缀补全 ReplaceStart 异常: %+v", rTrail)
	}
}

func TestCompleter_CacheGenRejectsStaleLateWrite(t *testing.T) {
	defer goleak.VerifyNone(t)

	inOld := make(chan struct{})
	releaseOld := make(chan struct{})
	curDir := "/old"
	c := complete.New(complete.Config{
		Commands: []string{"ls"},
		Clock:    func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) },
		ResolveRemoteDir: func(dir string) string {
			if dir == "" {
				return curDir
			}
			return dir
		},
		ListRemote: func(_ context.Context, _ string) ([]complete.Entry, error) {
			if curDir == "/old" {
				close(inOld)
				<-releaseOld
				return []complete.Entry{{Name: "stale_old.txt"}}, nil
			}
			return []complete.Entry{{Name: "fresh_new.txt"}}, nil
		},
	})

	err := conc.RunScoped(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		oldDone := make(chan complete.Result, 1)
		if gErr := n.Go(func(gCtx context.Context) error {
			oldDone <- c.Complete(gCtx, []rune("ls "), 3)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-inOld
		curDir = "/new"
		c.InvalidateCache()
		close(releaseOld)
		<-oldDone

		got := c.Complete(ctx, []rune("ls "), 3)
		if !got.SingleExact || got.Replacement != "fresh_new.txt" {
			t.Fatalf("旧目录迟到结果污染了新目录缓存: got=%+v", got)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped 失败: %v", err)
	}
}
