package complete_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
)

func TestCompleter_CommandRemoteLocalQuotingAndCache(t *testing.T) {
	defer goleak.VerifyNone(t)

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	remoteCalls := 0
	c := complete.New(complete.Config{
		Commands: []string{"ls", "ll", "lls", "lcd", "put", "get", "cp", "glob"},
		Clock:    func() time.Time { return now },
		ListRemote: func(_ context.Context, dir string) ([]complete.Entry, error) {
			remoteCalls++
			if dir == "sub" {
				return []complete.Entry{{Name: "hello world.txt"}, {Name: "hello there.txt"}}, nil
			}
			return []complete.Entry{
				{Name: ".hidden"},
				{Name: "alpha.txt"},
				{Name: "archive", IsDir: true},
				{Name: "sub", IsDir: true},
			}, nil
		},
		ListLocal: func(_ context.Context, _ string) ([]complete.Entry, error) {
			return []complete.Entry{
				{Name: "local file.bin"},
				{Name: "logs", IsDir: true},
			}, nil
		},
	})

	ctx := context.Background()
	assertCommandAndRemoteCompletion(t, ctx, c, &remoteCalls)
	assertLocalAndQuotedCompletion(t, ctx, c)
}

func assertCommandAndRemoteCompletion(t *testing.T, ctx context.Context, c *complete.Completer, remoteCalls *int) {
	t.Helper()
	// 1. 命令补全（多候选返回公共前缀 "ll"）。
	r1 := c.Complete(ctx, []rune("ll"), 2)
	if !slices.Equal(r1.Candidates, []string{"ll", "lls"}) || r1.Replacement != "ll" || r1.SingleExact {
		t.Fatalf("命令补全异常: %+v", r1)
	}
	// 2. 远端路径补全 + 缓存命中 + 隐藏文件过滤。
	r2 := c.Complete(ctx, []rune("ls a"), 4)
	if !slices.Equal(r2.Candidates, []string{"alpha.txt", "archive/"}) || r2.Replacement != "a" || *remoteCalls != 1 {
		t.Fatalf("远端补全异常: res=%+v calls=%d", r2, *remoteCalls)
	}
	r2b := c.Complete(ctx, []rune("ls al"), 5)
	if !r2b.SingleExact || r2b.Replacement != "alpha.txt" || !r2b.AppendSpace || *remoteCalls != 1 {
		t.Fatalf("缓存命中补全异常: res=%+v calls=%d", r2b, *remoteCalls)
	}
	rHidden := c.Complete(ctx, []rune("ls ."), 4)
	if !rHidden.SingleExact || rHidden.Replacement != ".hidden" {
		t.Fatalf("隐藏文件补全异常: %+v", rHidden)
	}
	c.InvalidateCache()
	_ = c.Complete(ctx, []rune("ls al"), 5)
	if *remoteCalls != 2 {
		t.Fatalf("InvalidateCache 后应重新查询，remoteCalls=%d", *remoteCalls)
	}
}

func assertLocalAndQuotedCompletion(t *testing.T, ctx context.Context, c *complete.Completer) {
	t.Helper()
	// 3. put 首参补全本机路径（含空格反斜杠转义），次参补全远端路径。
	rLocal := c.Complete(ctx, []rune("put loc"), 7)
	if !rLocal.SingleExact || rLocal.Replacement != `local\ file.bin` || !rLocal.AppendSpace {
		t.Fatalf("put 本地路径转义补全异常: %+v", rLocal)
	}
	rPutRemote := c.Complete(ctx, []rune("put local\\ file.bin s"), 21)
	if !rPutRemote.SingleExact || rPutRemote.Replacement != "sub/" || rPutRemote.AppendSpace {
		t.Fatalf("put 远端目录补全异常: %+v", rPutRemote)
	}
	// 4. 引号内公共前缀补全。
	rQuoted := c.Complete(ctx, []rune(`get "sub/hello`), 14)
	if rQuoted.Replacement != `"sub/hello ` || len(rQuoted.Candidates) != 2 {
		t.Fatalf("引号公共前缀补全异常: %+v", rQuoted)
	}
}
