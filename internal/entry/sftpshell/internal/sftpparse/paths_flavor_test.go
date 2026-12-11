package sftpparse

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestLocalPathFlavor_WindowsForwardSlashAndNoSwallow(t *testing.T) {
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	cwd, err := pathalg.ParseLocalDirFor("C:/work/sub", pathalg.LocalPathFlavorWindows)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(C:/work/sub): %v", err)
	}
	remoteSrc, err := pathalg.ParseAbsRemotePath("/srv/data.txt")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}

	assertWindowsBadForwardSlash(t, cwd, remoteSrc, errSyntax)

	root, dest, err := resolveOperatorDownloadTargetFor(cwd, remoteSrc, "../out.txt", pathalg.LocalPathFlavorWindows, errSyntax)
	if err != nil {
		t.Fatalf("resolveOperatorDownloadTargetFor(Windows, ../out.txt) 失败: %v", err)
	}
	if root.String() != "C:/work" || dest.String() != "out.txt" {
		t.Fatalf("回落解析失配: root=%q dest=%q", root.String(), dest.String())
	}

	posixCwd, err := pathalg.ParseLocalDirFor("/work", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(/work): %v", err)
	}
	pRoot, pDest, err := resolveOperatorDownloadTargetFor(posixCwd, remoteSrc, "sub/a:b", pathalg.LocalPathFlavorPOSIX, errSyntax)
	if err != nil || pRoot.String() != "/work" || pDest.String() != "sub/a:b" {
		t.Fatalf("POSIX resolveOperatorDownloadTargetFor(sub/a:b) 失配: root=%q dest=%q err=%v", pRoot.String(), pDest.String(), err)
	}
}

func assertWindowsBadForwardSlash(t *testing.T, cwd pathalg.LocalDir, remoteSrc pathalg.RemotePath, errSyntax error) {
	t.Helper()
	for _, bad := range []string{"sub/CON", "sub/a:b", "sub/file*", "sub/trail."} {
		if _, err := resolveLocalDirFor(cwd, bad, pathalg.LocalPathFlavorWindows, errSyntax); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("resolveLocalDirFor(Windows, %q) 期望 ErrInvalidComponent，实际=%v", bad, err)
		}
		if _, err := resolveLocalUploadPathFor(cwd, bad, pathalg.LocalPathFlavorWindows, errSyntax); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("resolveLocalUploadPathFor(Windows, %q) 期望 ErrInvalidComponent，实际=%v", bad, err)
		}
		if _, _, err := resolveOperatorDownloadTargetFor(cwd, remoteSrc, bad, pathalg.LocalPathFlavorWindows, errSyntax); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("resolveOperatorDownloadTargetFor(Windows, %q) 必须直返 ErrInvalidComponent 而非吞错回落，实际=%v", bad, err)
		}
	}
	if _, err := resolveLocalDirFor(cwd, "a:b", pathalg.LocalPathFlavorWindows, errSyntax); !errors.Is(err, errSyntax) {
		t.Fatalf("resolveLocalDirFor(Windows, a:b) 期望语法拒绝，实际=%v", err)
	}
	for _, bypass := range []string{"CON/../ok", "sub/CON/../ok", "sub/a:b/../ok"} {
		if _, err := resolveLocalDirFor(cwd, bypass, pathalg.LocalPathFlavorWindows, errSyntax); !errors.Is(err, pathalg.ErrInvalidComponent) {
			t.Fatalf("resolveLocalDirFor(Windows, %q) 必须在弹栈前返回 ErrInvalidComponent，实际=%v", bypass, err)
		}
	}
}

func TestSplitCleanAndAnchor_WinCaseFoldAndPOSIXComponent(t *testing.T) {
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	posixCwd, err := pathalg.ParseLocalDirFor("/work", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(/work): %v", err)
	}
	gotPOSIX, err := resolveLocalDirFor(posixCwd, "CON/../ok", pathalg.LocalPathFlavorPOSIX, errSyntax)
	if err != nil || gotPOSIX.String() != "/work/ok" {
		t.Fatalf("POSIX resolveLocalDirFor(CON/../ok) = (%v, %v), want (/work/ok, nil)", gotPOSIX, err)
	}

	winA, err := pathalg.ParseLocalSourcePathFor("C:/Users/Alice/Foo.txt", pathalg.LocalPathFlavorWindows)
	if err != nil {
		t.Fatalf("ParseLocalSourcePathFor(winA): %v", err)
	}
	winB, err := pathalg.ParseLocalSourcePathFor("C:/users/alice/foo.txt", pathalg.LocalPathFlavorWindows)
	if err != nil {
		t.Fatalf("ParseLocalSourcePathFor(winB): %v", err)
	}
	anchor, destA, destB, err := anchorTwoLocalSourcesFor(winA, winB, pathalg.LocalPathFlavorPOSIX, errSyntax)
	if err != nil || anchor.String() != "C:/Users/Alice" || destA.String() != "Foo.txt" || destB.String() != "foo.txt" {
		t.Fatalf("Windows 盘符共享父目录大小写折叠失配: anchor=%q destA=%q destB=%q err=%v", anchor, destA, destB, err)
	}

	posA, err := pathalg.ParseLocalSourcePathFor("/Work/a.txt", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalSourcePathFor(posA): %v", err)
	}
	posB, err := pathalg.ParseLocalSourcePathFor("/work/b.txt", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalSourcePathFor(posB): %v", err)
	}
	pAnchor, pA, pB, err := anchorTwoLocalSourcesFor(posA, posB, pathalg.LocalPathFlavorPOSIX, errSyntax)
	if err != nil || pAnchor.String() != "/" || pA.String() != "Work/a.txt" || pB.String() != "work/b.txt" {
		t.Fatalf("POSIX 共享父目录应保持大小写敏感: anchor=%q destA=%q destB=%q err=%v", pAnchor, pA, pB, err)
	}
}
