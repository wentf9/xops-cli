package sftpglob_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func mustSingleToken(t *testing.T, rawLine string) sftpparse.ParsedToken {
	t.Helper()
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	toks, err := sftpparse.ParseLineTokens(rawLine, errSyntax)
	if err != nil || len(toks) != 1 {
		t.Fatalf("ParseLineTokens(%q) = (%v, %v), want 1 token", rawLine, toks, err)
	}
	return toks[0]
}

func TestStructuredTokenGlob_QuotesBackslashesAndWindowsDrive(t *testing.T) {
	defer goleak.VerifyNone(t)
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	errNotFound := errors.New("not found")

	remoteTree := map[string][]sftpglob.Entry{
		"": {
			{Name: "a.log"},
			{Name: "b.log"},
			{Name: "a\\xyz_b"},
			{Name: "a\\*b"},
			{Name: "aXb"},
		},
	}
	remoteLister := func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		entries, ok := remoteTree[dir]
		if !ok {
			return nil, errNotFound
		}
		return entries, nil
	}

	t.Run("quoted_and_escaped_literals_zero_rpc", func(t *testing.T) {
		assertGlobQuotedAndEscapedLiteralsZeroRPC(t, errSyntax, errNotFound)
	})

	t.Run("even_backslashes_active_wildcard", func(t *testing.T) {
		gotEven, expanded, err := sftpglob.ExpandMany(context.Background(), []sftpparse.ParsedToken{mustSingleToken(t, `a\\*b`)}, false, remoteLister, errSyntax, errNotFound)
		if err != nil || !expanded || !slices.Equal(gotEven, []string{`a\*b`, `a\xyz_b`}) {
			t.Fatalf("ExpandMany(a\\\\*b) = (%v, %v, %v), want [a\\*b a\\xyz_b]", gotEven, expanded, err)
		}
	})

	t.Run("windows_drive_path_glob_split", func(t *testing.T) {
		assertGlobWindowsDrivePathSplit(t, errSyntax, errNotFound)
	})
}

func assertGlobQuotedAndEscapedLiteralsZeroRPC(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	zeroRPC := func(context.Context, string) ([]sftpglob.Entry, error) {
		t.Fatal("字面量词元不应触发任何目录列举 RPC")
		return nil, nil
	}
	for _, tc := range []struct {
		line string
		want string
	}{
		{`'*.log'`, "*.log"},
		{`"a*b.txt"`, "a*b.txt"},
		{`"file[0].txt"`, "file[0].txt"},
		{`\*.txt`, "*.txt"},
		{`a\\\*b`, `a\*b`},
	} {
		tok := mustSingleToken(t, tc.line)
		got, expanded, err := sftpglob.ExpandMany(context.Background(), []sftpparse.ParsedToken{tok}, false, zeroRPC, errSyntax, errNotFound)
		if err != nil || expanded || !slices.Equal(got, []string{tc.want}) {
			t.Fatalf("ExpandMany(%s) = (%v, expanded=%v, err=%v), want ([%q], false, nil)", tc.line, got, expanded, err, tc.want)
		}
	}
}

func assertGlobWindowsDrivePathSplit(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	winTree := map[string][]sftpglob.Entry{
		"C:/foo": {
			{Name: "one.txt"},
			{Name: "two.txt"},
			{Name: "skip.log"},
		},
	}
	var listedDirs []string
	winLister := func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		listedDirs = append(listedDirs, dir)
		entries, ok := winTree[dir]
		if !ok {
			return nil, errNotFound
		}
		return entries, nil
	}
	gotWinTxt, expWin, err := sftpglob.ExpandMany(context.Background(), []sftpparse.ParsedToken{mustSingleToken(t, `C:\foo\*.txt`)}, true, winLister, errSyntax, errNotFound)
	if err != nil || !expWin || !slices.Equal(gotWinTxt, []string{"C:/foo/one.txt", "C:/foo/two.txt"}) {
		t.Fatalf("ExpandMany(C:\\foo\\*.txt) = (%v, %v, %v)", gotWinTxt, expWin, err)
	}
	gotWinAll, _, err := sftpglob.ExpandMany(context.Background(), []sftpparse.ParsedToken{mustSingleToken(t, `C:\foo\*`)}, true, winLister, errSyntax, errNotFound)
	if err != nil || !slices.Equal(gotWinAll, []string{"C:/foo/one.txt", "C:/foo/skip.log", "C:/foo/two.txt"}) {
		t.Fatalf("ExpandMany(C:\\foo\\*) = (%v, %v)", gotWinAll, err)
	}
	if !slices.Equal(listedDirs, []string{"C:/foo", "C:/foo"}) {
		t.Fatalf("Windows 盘符列举目录 = %v, want [C:/foo C:/foo]", listedDirs)
	}
}

func TestExpandSegments_MultiLevelHiddenAndDirOnly(t *testing.T) {
	defer goleak.VerifyNone(t)
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	errNotFound := errors.New("not found")

	tree := map[string][]sftpglob.Entry{
		"/srv": {
			{Name: "app", IsDir: true},
			{Name: "web", IsDir: true},
			{Name: ".secret", IsDir: true},
			{Name: "readme.md", IsDir: false},
		},
		"/srv/app": {
			{Name: "a.log", IsDir: false},
			{Name: ".env", IsDir: false},
			{Name: "conf", IsDir: true},
		},
		"/srv/app/conf": {
			{Name: "prod.yaml", IsDir: false},
		},
		"/srv/web": {
			{Name: "b.log", IsDir: false},
			{Name: "conf", IsDir: true},
		},
		"/srv/web/conf": {
			{Name: "dev.yaml", IsDir: false},
		},
		"/srv/.secret": {
			{Name: "hidden.log", IsDir: false},
		},
		"dir*": {
			{Name: "sub", IsDir: true},
		},
		"dir*/sub": {
			{Name: "hit.txt", IsDir: false},
		},
	}
	lister := func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		entries, ok := tree[dir]
		if !ok {
			return nil, errNotFound
		}
		return entries, nil
	}

	got, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "/srv/*/*.log"), false, lister, nil, errSyntax, errNotFound)
	if err != nil {
		t.Fatalf("ExpandSegments(/srv/*/*.log): %v", err)
	}
	want := []string{"/srv/app/a.log", "/srv/web/b.log"}
	if !slices.Equal(got, want) {
		t.Fatalf("multi-level = %v, want %v", got, want)
	}

	gotHidden, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "/srv/.*/*.log"), false, lister, nil, errSyntax, errNotFound)
	if err != nil || !slices.Equal(gotHidden, []string{"/srv/.secret/hidden.log"}) {
		t.Fatalf("hidden multi-level = (%v, %v)", gotHidden, err)
	}

	gotConf, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "/srv/*/conf/*.yaml"), false, lister, nil, errSyntax, errNotFound)
	if err != nil || !slices.Equal(gotConf, []string{"/srv/app/conf/prod.yaml", "/srv/web/conf/dev.yaml"}) {
		t.Fatalf("mid-literal = (%v, %v)", gotConf, err)
	}

	gotDirs, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "/srv/*/"), false, lister, nil, errSyntax, errNotFound)
	if err != nil || !slices.Equal(gotDirs, []string{"/srv/app", "/srv/web"}) {
		t.Fatalf("dir-only = (%v, %v)", gotDirs, err)
	}

	gotEsc, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, `dir\*/sub/*.txt`), false, lister, nil, errSyntax, errNotFound)
	if err != nil || !slices.Equal(gotEsc, []string{"dir*/sub/hit.txt"}) {
		t.Fatalf("escaped prefix + glob = (%v, %v)", gotEsc, err)
	}

	_, err = sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "/srv/*/*.nope"), false, lister, nil, errSyntax, errNotFound)
	if !errors.Is(err, errNotFound) {
		t.Fatalf("no match err = %v, want errNotFound", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobNoMatch {
		t.Fatalf("no match ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobNoMatch)
	}
}

func TestExpandSegments_NonFirstLevelFatalErrorAbortsImmediately(t *testing.T) {
	defer goleak.VerifyNone(t)
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	errNotFound := engine.ErrNotFound

	t.Run("fatal_engine_halted_aborts_immediately", func(t *testing.T) {
		assertGlobFatalHaltedAborts(t, errSyntax, errNotFound)
	})
	t.Run("concurrent_not_found_dir_skipped", func(t *testing.T) {
		assertGlobConcurrentVanishSkipped(t, errSyntax, errNotFound)
	})
}

func assertGlobFatalHaltedAborts(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	var visited []string
	_, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "*/*.txt"), false, func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		visited = append(visited, dir)
		switch dir {
		case "":
			return []sftpglob.Entry{
				{Name: "d1", IsDir: true}, {Name: "d2", IsDir: true}, {Name: "d3", IsDir: true}, {Name: "d4", IsDir: true},
			}, nil
		case "d1":
			return []sftpglob.Entry{{Name: "ok.txt"}}, nil
		case "d2":
			return nil, engine.ErrEngineHalted
		default:
			return []sftpglob.Entry{{Name: "should_not_visit.txt"}}, nil
		}
	}, nil, errSyntax, errNotFound)
	if !errors.Is(err, engine.ErrEngineHalted) {
		t.Fatalf("非首层 ErrEngineHalted 必须立即传播，实际 err=%v", err)
	}
	if !slices.Equal(visited, []string{"", "d1", "d2"}) {
		t.Fatalf("遇到 ErrEngineHalted 后不得继续发后续目录 RPC，实际 visited=%v", visited)
	}
}

func assertGlobConcurrentVanishSkipped(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	got, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "*/*.txt"), false, func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		switch dir {
		case "":
			return []sftpglob.Entry{{Name: "d1", IsDir: true}, {Name: "d2", IsDir: true}, {Name: "d3", IsDir: true}}, nil
		case "d1":
			return []sftpglob.Entry{{Name: "a.txt"}}, nil
		case "d2":
			return nil, errNotFound
		case "d3":
			return []sftpglob.Entry{{Name: "c.txt"}}, nil
		default:
			return nil, errNotFound
		}
	}, nil, errSyntax, errNotFound)
	if err != nil || !slices.Equal(got, []string{"d1/a.txt", "d3/c.txt"}) {
		t.Fatalf("并发消失子目录应跳过并继续命中其余目录: got=%v err=%v", got, err)
	}
}

func TestExpandSegments_HardBoundsMatchesDepthAndDirs(t *testing.T) {
	defer goleak.VerifyNone(t)
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	errNotFound := errors.New("not found")

	t.Run("max_glob_depth_zero_rpc", func(t *testing.T) {
		assertGlobDepthHardLimit(t, errSyntax, errNotFound)
	})
	t.Run("max_glob_matches_exceeded", func(t *testing.T) {
		assertGlobMatchHardLimit(t, errSyntax, errNotFound)
	})
	t.Run("max_glob_dirs_exceeded", func(t *testing.T) {
		assertGlobDirHardLimit(t, errSyntax, errNotFound)
	})
	t.Run("invalid_pattern_zero_rpc", func(t *testing.T) {
		assertGlobInvalidPatternZeroRPC(t, errSyntax, errNotFound)
	})
}

func assertGlobDepthHardLimit(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	rpcCalls := 0
	deepPat := mustSingleToken(t, strings.Repeat("*/", sftpglob.MaxGlobDepth)+"*")
	_, err := sftpglob.ExpandSegments(context.Background(), deepPat, false, func(context.Context, string) ([]sftpglob.Entry, error) {
		rpcCalls++
		return nil, nil
	}, nil, errSyntax, errNotFound)
	if !errors.Is(err, errSyntax) || rpcCalls != 0 {
		t.Fatalf("depth limit err=%v rpcCalls=%d", err, rpcCalls)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobDepthExceeded {
		t.Fatalf("depth limit ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobDepthExceeded)
	}
}

func assertGlobMatchHardLimit(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	manyFiles := make([]sftpglob.Entry, sftpglob.MaxGlobMatches+1)
	for i := range manyFiles {
		manyFiles[i] = sftpglob.Entry{Name: fmt.Sprintf("f-%04d.log", i)}
	}
	_, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "*.log"), false, func(context.Context, string) ([]sftpglob.Entry, error) {
		return manyFiles, nil
	}, nil, errSyntax, errNotFound)
	if !errors.Is(err, errSyntax) {
		t.Fatalf("match limit err = %v, want errSyntax", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobLimitExceeded {
		t.Fatalf("match limit ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobLimitExceeded)
	}
}

func assertGlobDirHardLimit(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	manyDirs := make([]sftpglob.Entry, sftpglob.MaxGlobDirs)
	for i := range manyDirs {
		manyDirs[i] = sftpglob.Entry{Name: fmt.Sprintf("d-%03d", i), IsDir: true}
	}
	dirCalls := 0
	_, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "*/*.txt"), false, func(_ context.Context, dir string) ([]sftpglob.Entry, error) {
		dirCalls++
		if dir == "" {
			return manyDirs, nil
		}
		return []sftpglob.Entry{{Name: "a.txt"}}, nil
	}, nil, errSyntax, errNotFound)
	if !errors.Is(err, errSyntax) || dirCalls != sftpglob.MaxGlobDirs {
		t.Fatalf("dir limit err=%v dirCalls=%d want=%d", err, dirCalls, sftpglob.MaxGlobDirs)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobDirLimitExceeded {
		t.Fatalf("dir limit ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobDirLimitExceeded)
	}
}

func assertGlobInvalidPatternZeroRPC(t *testing.T, errSyntax, errNotFound error) {
	t.Helper()
	badCalls := 0
	_, err := sftpglob.ExpandSegments(context.Background(), mustSingleToken(t, "[abc"), false, func(context.Context, string) ([]sftpglob.Entry, error) {
		badCalls++
		return nil, nil
	}, nil, errSyntax, errNotFound)
	if !errors.Is(err, errSyntax) || badCalls != 0 {
		t.Fatalf("invalid pattern err=%v calls=%d", err, badCalls)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobInvalidPattern {
		t.Fatalf("invalid pattern ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobInvalidPattern)
	}
}
