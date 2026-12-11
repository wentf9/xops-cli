package xferfmt

import (
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
)

func TestFormatHumanDuration_Ranges(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0ms"},
		{-time.Millisecond, "0ms"},
		{10 * time.Microsecond, "<0.1ms"},
		{420 * time.Microsecond, "0.4ms"},
		{116_432_198 * time.Nanosecond, "116ms"},
		{999_800_000 * time.Nanosecond, "1.0s"},
		{1420 * time.Millisecond, "1.4s"},
		{59_960 * time.Millisecond, "1m00s"},
		{135 * time.Second, "2m15s"},
		{3665 * time.Second, "1h01m05s"},
	}
	for _, tc := range cases {
		if got := FormatHumanDuration(tc.in); got != tc.want {
			t.Errorf("FormatHumanDuration(%v) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
}

func TestBatchProgressLabelAndAliasSelection(t *testing.T) {
	if got := BatchProgressLabel("/tmp/work/hello.txt", "/tmp/dest/"); got != "hello.txt" {
		t.Fatalf("目录目标应补入本地源文件名，实际=%q", got)
	}
	if got := BatchProgressLabel("hello.txt", "."); got != "hello.txt" {
		t.Fatalf("当前目录目标应补入本地源文件名，实际=%q", got)
	}
	if got := BatchProgressLabel("hello.txt", "/tmp/custom.txt"); got != "/tmp/custom.txt" {
		t.Fatalf("显式远端文件名应原样保留，实际=%q", got)
	}

	nid, _ := inventory.ParseNodeID("wuyue-10-0-0-50-22")
	al1, _ := inventory.ParseAlias("ubuntu")
	al2, _ := inventory.ParseAlias("ub-dev")

	var itemRaw engine.SelectionItem
	itemRaw.NodeID = nid
	itemRaw.Summary.Aliases = []inventory.Alias{al1, al2}
	itemRaw.Summary.RawInput = "ub-dev"
	if gotRaw := PickSelectionDisplayLabel(itemRaw, nil, nil); gotRaw != "ub-dev" {
		t.Fatalf("RawInput 应优先，实际=%q", gotRaw)
	}

	var itemUser engine.SelectionItem
	itemUser.NodeID = nid
	itemUser.Summary.Aliases = []inventory.Alias{al1, al2}
	if gotUser := PickSelectionDisplayLabel(itemUser, []string{"ub-dev"}, nil); gotUser != "ub-dev" {
		t.Fatalf("用户输入的别名应优先，实际=%q", gotUser)
	}
	if gotPrimary := PickSelectionDisplayLabel(itemUser, nil, nil); gotPrimary != "ubuntu" {
		t.Fatalf("无显式输入时应回落节点主别名 ubuntu，实际=%q", gotPrimary)
	}
}
