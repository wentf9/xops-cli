package tuiview_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRenderHostsView_AliasColumnAlignmentBilingualAndZeroOverhead(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	zhLoc := mustLoc(t, domi18n.LocaleZh)

	snapNoAlias := baseSnap(100, 24, true)
	snapNoAlias.TotalHosts = 2
	snapNoAlias.FilteredHosts = []tuiform.HostItem{
		{NodeID: "ubuntu", Endpoint: "192.168.100.25:22", User: "ops", Origin: "managed", IsManagedNode: true},
		{NodeID: "bsd", Endpoint: "192.168.100.26:22", User: "ops", Origin: "managed", IsManagedNode: true},
	}
	noAliasEn := tuiview.RenderWorkbench(enLoc, snapNoAlias).Content
	if strings.Contains(noAliasEn, "alias=") {
		t.Fatalf("无别名主机不应输出 alias= 列:\n%s", noAliasEn)
	}

	hosts := []tuiform.HostItem{
		{
			NodeID: "web-01", Endpoint: "10.0.0.1:10039", User: "root", Origin: "managed",
			Aliases: []string{"vm39", "39"}, HostAliases: []string{"vm39", "web-01", "vip-39"},
			IsManagedNode: true,
		},
		{
			NodeID: "bastion", Endpoint: "10.0.0.2:22", User: "deploy", Origin: "managed",
			IsManagedNode: true,
		},
		{
			NodeID: "edge-host", TargetSpec: "10.10.0.5:22", HostID: "edge-host",
			Endpoint: "10.10.0.5:22", Origin: "host",
			Aliases: []string{"edge-hk", "\x1b[31mhk-alt\x1b[0m\u202e"}, IsStandaloneHost: true,
		},
	}
	snap := baseSnap(120, 24, true)
	snap.TotalHosts = len(hosts)
	snap.AllHosts = hosts
	snap.FilteredHosts = hosts

	for _, tc := range []struct {
		name      string
		loc       *i18n.Localizer
		wantLabel string
		wantRow0  string
		wantRow2  string
	}{
		{"EN", enLoc, "alias=", "alias=vm39,39,vip-39", "alias=edge-hk,hk-alt"},
		{"ZH", zhLoc, "别名=", "别名=vm39,39,vip-39", "别名=edge-hk,hk-alt"},
	} {
		view := tuiview.RenderWorkbench(tc.loc, snap).Content
		if strings.Contains(view, "\x1b[31m") || strings.ContainsRune(view, '\u202e') {
			t.Fatalf("%s 视图未清洗别名中的 ANSI/Bidi 字符:\n%q", tc.name, view)
		}
		lines := strippedLines(view)
		assertEndpointsAligned(t, tc.name, lines, "10.0.0.1:10039", "10.0.0.2:22", "10.10.0.5:22")
		if !strings.Contains(view, tc.wantRow0) || !strings.Contains(view, tc.wantRow2) {
			t.Fatalf("%s 缺少期望去重/合并且净化后的别名显示 (%q / %q):\n%s", tc.name, tc.wantRow0, tc.wantRow2, view)
		}
		if strings.Contains(view, tc.wantLabel+"web-01") || strings.Contains(view, ",web-01") {
			t.Fatalf("%s 不得重复展示与 NodeID 相同的 Host 别名:\n%s", tc.name, view)
		}
		assertViewMaxCols(t, tc.name, lines, 120)
	}
}

func TestRenderHostsView_NarrowAliasCompactionFilterRankingAndEdgeWidths(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	hosts := []tuiform.HostItem{
		{
			NodeID: "web-01", Endpoint: "192.0.2.10:22", User: "deploy", Origin: "managed",
			Aliases:       []string{"prod-frontend-hk-primary", "web1-ip", "hk"},
			IsManagedNode: true,
		},
		{
			NodeID: "db-01", Endpoint: "192.0.2.20:22", User: "ops", Origin: "managed",
			Aliases:       []string{"super-long-single-database-alias"},
			IsManagedNode: true,
		},
	}

	// At 100 cols without filter: multi-alias compacts with +N, single long alias uses ellipsis.
	snap100 := baseSnap(100, 24, true)
	snap100.TotalHosts = len(hosts)
	snap100.AllHosts = hosts
	snap100.FilteredHosts = hosts
	view100 := tuiview.RenderWorkbench(enLoc, snap100).Content
	if !strings.Contains(view100, ",+2") || !strings.Contains(view100, "alias=super-long-single…") ||
		!strings.Contains(view100, "192.0.2.10:22") || !strings.Contains(view100, "192.0.2.20:22") {
		t.Fatalf("100 列下多别名折叠、单长别名省略或端点可见性异常:\n%s", view100)
	}
	assertViewMaxCols(t, "100-col compaction", strippedLines(view100), 100)

	// Exact alias match ("hk") ranks ahead of long substring match ("prod-frontend-hk-primary").
	snapFiltered := baseSnap(100, 24, true)
	snapFiltered.TotalHosts = len(hosts)
	snapFiltered.AllHosts = hosts
	snapFiltered.FilteredHosts = hosts[:1]
	snapFiltered.FilterQuery = "hk"
	viewFiltered := tuiview.RenderWorkbench(enLoc, snapFiltered).Content
	if !strings.Contains(viewFiltered, "alias=hk,web1-ip,+1") && !strings.Contains(viewFiltered, "alias=hk,+2") {
		t.Fatalf("过滤精确命中后置别名时应排在长子串别名之前:\n%s", viewFiltered)
	}
	assertViewMaxCols(t, "100-col filtered compaction", strippedLines(viewFiltered), 100)

	// Width == 0 (unlimited): full untruncated alias list renders cleanly.
	snapUnlim := baseSnap(0, 24, true)
	snapUnlim.TotalHosts = len(hosts)
	snapUnlim.AllHosts = hosts
	snapUnlim.FilteredHosts = hosts
	viewUnlim := tuiview.RenderWorkbench(enLoc, snapUnlim).Content
	if !strings.Contains(viewUnlim, "alias=prod-frontend-hk-primary,web1-ip,hk") ||
		!strings.Contains(viewUnlim, "alias=super-long-single-database-alias") {
		t.Fatalf("Width=0 时不应截断别名:\n%s", viewUnlim)
	}

	// Ultra-narrow (< 72 cols), double-digit +10 compaction, and wide CJK alias alignment.
	many := make([]string, 11)
	for i := range many {
		many[i] = fmt.Sprintf("alias-long-%02d", i+1)
	}
	edgeHosts := []tuiform.HostItem{
		{NodeID: "n1", Endpoint: "10.0.0.1:22", User: "u", Origin: "managed", Aliases: many, IsManagedNode: true},
		{NodeID: "n2", Endpoint: "10.0.0.2:22", User: "u", Origin: "managed", Aliases: []string{"生产网关节点", "备用入口"}, IsManagedNode: true},
	}
	for _, w := range []int{60, 80} {
		s := baseSnap(w, 24, true)
		s.TotalHosts = len(edgeHosts)
		s.AllHosts = edgeHosts
		s.FilteredHosts = edgeHosts
		got := tuiview.RenderWorkbench(enLoc, s).Content
		if !strings.Contains(got, ",+10") {
			t.Fatalf("宽度 %d 下 11 别名应折叠为 ,+10:\n%s", w, got)
		}
		assertViewMaxCols(t, fmt.Sprintf("%d-col edge compaction", w), strippedLines(got), w)
	}
}

func TestRenderViewsAndModals_TargetAliasIsolationAmbiguityAndWidthBudgets(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	zhLoc := mustLoc(t, domi18n.LocaleZh)

	// P1-1 regression: Managed Node "edge-01" and Standalone Host "edge-01" coexist (standalone sorted first),
	// plus two standalone hosts sharing the same endpoint "10.10.0.9:22".
	hosts := []tuiform.HostItem{
		{
			NodeID: "edge-01", TargetSpec: "10.10.0.5:22", HostID: "edge-01",
			Endpoint: "10.10.0.5:22", Origin: "host",
			Aliases: []string{"bare-host"}, IsStandaloneHost: true,
		},
		{
			NodeID: "edge-01", TargetSpec: "edge-01", HostID: "host-edge-01",
			DirectIdentityID: algebraic.Some("id-edge"), Endpoint: "10.10.0.1:22", User: "ops",
			Origin: "managed", Aliases: []string{"prod-node"}, HostAliases: []string{"vip-node"},
			SyncSourceLabel: "openssh:~/.ssh/config#edge-01", IsManagedNode: true,
		},
		{
			NodeID: "h-blue", TargetSpec: "10.10.0.9:22", HostID: "h-blue",
			Endpoint: "10.10.0.9:22", Origin: "host",
			Aliases: []string{"blue-env"}, IsStandaloneHost: true,
		},
		{
			NodeID: "h-green", TargetSpec: "10.10.0.9:22", HostID: "h-green",
			Endpoint: "10.10.0.9:22", Origin: "host",
			Aliases: []string{"green-env"}, IsStandaloneHost: true,
		},
	}

	assertConfirmDeleteEntityIsolation(t, enLoc, zhLoc, hosts)
	assertMetricsLogsTargetIsolationAndAmbiguity(t, enLoc, zhLoc, hosts)
	assertNarrowMetricsLogsAndModalTitleBudgets(t, enLoc)

	// NodeForm edit & bind modes display read-only Host Aliases with aligned colons at col 30,
	// without leaking origHostAliases into BuildBundle or surviving Close().
	assertNodeFormHostAliasesAlignedAndIsolated(t, enLoc, zhLoc, hosts[1], false)
	assertNodeFormHostAliasesAlignedAndIsolated(t, enLoc, zhLoc, hosts[0], true)
}

func assertConfirmDeleteEntityIsolation(t *testing.T, enLoc, zhLoc *i18n.Localizer, hosts []tuiform.HostItem) {
	t.Helper()
	var cm tuiform.ConfirmModal
	cm.Open("edge-01")
	snap := baseSnap(120, 24, true)
	snap.AllHosts = hosts
	snap.ConfirmModal = &cm

	delNode := tuiview.RenderWorkbench(enLoc, snap).Content
	if !strings.Contains(delNode, "edge-01 (prod-node,vip-node)") || strings.Contains(delNode, "bare-host") {
		t.Fatalf("删除托管节点 edge-01 不得错显同名独立主机别名:\n%s", delNode)
	}

	cm.OpenHost("edge-01")
	delHost := tuiview.RenderWorkbench(zhLoc, snap).Content
	if !strings.Contains(delHost, "edge-01 (bare-host)") || strings.Contains(delHost, "prod-node") {
		t.Fatalf("删除独立主机 edge-01 不得错显同名托管节点别名:\n%s", delHost)
	}
}

func assertMetricsLogsTargetIsolationAndAmbiguity(t *testing.T, enLoc, zhLoc *i18n.Localizer, hosts []tuiform.HostItem) {
	t.Helper()
	// Metrics for managed node "edge-01" (even when FilteredHosts hides it) must show prod-node, not bare-host.
	snapM := baseSnap(120, 24, true)
	snapM.Section = tuiview.SectionMetrics
	snapM.ActiveViewLabelKey = i18n.KeyTUIViewMetrics
	snapM.AllHosts = hosts
	snapM.FilteredHosts = hosts[2:]
	snapM.MetricsTarget = "edge-01"
	gotM := tuiview.RenderWorkbench(enLoc, snapM).Content
	if !strings.Contains(gotM, "target=edge-01 (prod-node,vip-node)") || strings.Contains(gotM, "bare-host") {
		t.Fatalf("Metrics 目标 edge-01 应匹配托管节点别名而非同名独立主机:\n%s", gotM)
	}

	// Logs for unique standalone host endpoint "10.10.0.5:22" shows bare-host.
	snapL := baseSnap(120, 24, true)
	snapL.Section = tuiview.SectionLogs
	snapL.ActiveViewLabelKey = i18n.KeyTUIViewLogs
	snapL.AllHosts = hosts
	snapL.LogsTarget = "10.10.0.5:22"
	gotL := tuiview.RenderWorkbench(zhLoc, snapL).Content
	if !strings.Contains(gotL, "目标=10.10.0.5:22 (bare-host)") {
		t.Fatalf("Logs 唯一独立主机端点应展示别名 bare-host:\n%s", gotL)
	}

	// Ambiguous standalone host endpoint "10.10.0.9:22" (shared by h-blue & h-green) must NOT guess an alias.
	snapL.LogsTarget = "10.10.0.9:22"
	gotAmb := tuiview.RenderWorkbench(enLoc, snapL).Content
	if strings.Contains(gotAmb, "blue-env") || strings.Contains(gotAmb, "green-env") {
		t.Fatalf("多台独立主机共享同一端点时不得任意套用别名:\n%s", gotAmb)
	}
	if !strings.Contains(gotAmb, "target=10.10.0.9:22 ") {
		t.Fatalf("歧义端点应保留原始目标展示:\n%s", gotAmb)
	}
}

func assertNarrowMetricsLogsAndModalTitleBudgets(t *testing.T, enLoc *i18n.Localizer) {
	t.Helper()
	longHosts := []tuiform.HostItem{
		{
			NodeID: "root-10.0.0.1-10039", TargetSpec: "root-10.0.0.1-10039", HostID: "h-39",
			Endpoint: "10.0.0.1:10039", User: "root", Origin: "managed",
			Aliases: []string{"vm39", "prod-api-primary", "hk-edge"}, IsManagedNode: true,
		},
		{
			NodeID: "very-long-production-gateway-01", TargetSpec: "very-long-production-gateway-01", HostID: "h-gw",
			Endpoint: "10.0.0.9:22", User: "ops", Origin: "managed",
			Aliases: []string{"prod-api-primary", "vm39", "hk-edge"}, IsManagedNode: true,
		},
	}

	// P1-2a: Metrics EN streaming + [PAUSED] at 100 cols and 80 cols must stay within width and preserve [PAUSED].
	for _, w := range []int{100, 80} {
		s := baseSnap(w, 24, true)
		s.Section = tuiview.SectionMetrics
		s.ActiveViewLabelKey = i18n.KeyTUIViewMetrics
		s.AllHosts = longHosts
		s.MetricsActive = true
		s.MetricsPaused = true
		s.MetricsTarget = "root-10.0.0.1-10039"
		got := tuiview.RenderWorkbench(enLoc, s).Content
		if !strings.Contains(got, "[PAUSED]") {
			t.Fatalf("Metrics %d 列下不得截断 [PAUSED] 徽标:\n%s", w, got)
		}
		assertViewMaxCols(t, fmt.Sprintf("Metrics %d-col paused", w), strippedLines(got), w)
	}

	// P1-2b: Logs EN streaming with 100 lines at 80 cols must stay within width and keep lines=100.
	sLogs := baseSnap(80, 24, true)
	sLogs.Section = tuiview.SectionLogs
	sLogs.ActiveViewLabelKey = i18n.KeyTUIViewLogs
	sLogs.AllHosts = longHosts
	sLogs.LogsActive = true
	sLogs.LogsTarget = "root-10.0.0.1-10039"
	sLogs.FilteredLogs = make([]engine.LogEntry, 100)
	gotLogs := tuiview.RenderWorkbench(enLoc, sLogs).Content
	if !strings.Contains(gotLogs, "lines=100") || !strings.Contains(gotLogs, "(vm39,+2)") {
		t.Fatalf("Logs 80 列下应按预算折叠别名并保留 lines=100:\n%s", gotLogs)
	}
	assertViewMaxCols(t, "Logs 80-col streaming", strippedLines(gotLogs), 80)

	// P1-2c: LogSourceModal at 80 cols with 31-col NodeID + aliases must fit inside modal border (<= 80 cols).
	var lm tuiform.LogSourceModal
	lm.Open("very-long-production-gateway-01", "/var/log/syslog", tuiform.LogSourceManualPath)
	sModal := baseSnap(80, 24, true)
	sModal.AllHosts = longHosts
	sModal.LogSourceModal = &lm
	gotModal := tuiview.RenderWorkbench(enLoc, sModal).Content
	if !strings.Contains(gotModal, "very-long-production-gateway-01 (") {
		t.Fatalf("LogSourceModal 80 列下应展示预算内别名提示:\n%s", gotModal)
	}
	assertViewMaxCols(t, "LogSourceModal 80-col", strippedLines(gotModal), 80)
}

func assertNodeFormHostAliasesAlignedAndIsolated(t *testing.T, enLoc, zhLoc *i18n.Localizer, item tuiform.HostItem, bind bool) {
	t.Helper()
	var nf tuiform.NodeForm
	if bind {
		nf.OpenBindHost(item)
	} else {
		nf.OpenEdit(item)
	}
	snap := baseSnap(120, 36, true)
	snap.NodeForm = &nf
	for _, tc := range []struct {
		name  string
		loc   *i18n.Localizer
		label string
	}{
		{"EN", enLoc, "Host Aliases (read-only)"},
		{"ZH", zhLoc, "主机别名（只读）"},
	} {
		lines := strippedLines(tuiview.RenderWorkbench(tc.loc, snap).Content)
		found := false
		for _, line := range lines {
			if !strings.Contains(line, tc.label) {
				continue
			}
			before, _, ok := strings.Cut(line, ": ")
			if !ok {
				t.Fatalf("%s read-only Host Aliases 行缺少 ': ': %q", tc.name, line)
			}
			if gotCols := termkit.StringWidth(before); gotCols != 30 {
				t.Fatalf("%s read-only Host Aliases 冒号列错位: got=%d want=30 line=%q", tc.name, gotCols, line)
			}
			found = true
		}
		if !found {
			t.Fatalf("%s NodeForm 缺少 %q 行:\n%s", tc.name, tc.label, strings.Join(lines, "\n"))
		}
	}
	if !bind {
		bundle, err := nf.BuildBundle()
		if err != nil {
			t.Fatalf("OpenEdit BuildBundle: %v", err)
		}
		if len(bundle.Host.Aliases()) != 0 {
			t.Fatalf("OpenEdit BuildBundle 不得将展示用 origHostAliases 写入新建 HostSpec: %v", bundle.Host.Aliases())
		}
		if len(bundle.Node.Aliases()) != 1 || bundle.Node.Aliases()[0].String() != "prod-node" {
			t.Fatalf("OpenEdit BuildBundle 不得污染 Node.Aliases: %v", bundle.Node.Aliases())
		}
	}
	nf.Close()
	if got := nf.HostAliases(); len(got) != 0 {
		t.Fatalf("Close() 后 HostAliases() 必须返回空，实际=%v", got)
	}
}

func assertEndpointsAligned(t *testing.T, label string, lines []string, endpoints ...string) {
	t.Helper()
	wantCol := -1
	for _, ep := range endpoints {
		col := -1
		for _, line := range lines {
			if idx := strings.Index(line, ep); idx >= 0 {
				col = termkit.StringWidth(line[:idx])
				break
			}
		}
		if col < 0 {
			t.Fatalf("%s 未找到对齐参照端点 %q", label, ep)
		}
		if wantCol < 0 {
			wantCol = col
		} else if col != wantCol {
			t.Fatalf("%s 端点列未垂直对齐: %q@col=%d vs want=%d", label, ep, col, wantCol)
		}
	}
}

func assertViewMaxCols(t *testing.T, label string, lines []string, maxCols int) {
	t.Helper()
	for i, line := range lines {
		if w := termkit.StringWidth(line); w > maxCols {
			t.Fatalf("%s 行 %d 超出最大列宽 (%d > %d): %q", label, i, w, maxCols, line)
		}
	}
}
