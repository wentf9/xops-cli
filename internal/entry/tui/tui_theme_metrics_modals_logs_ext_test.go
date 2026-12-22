package tui_test

import (
	"bytes"
	"context"
	"image/color"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.uber.org/goleak"
)

type fullP4FakeEngine struct {
	*fakeEngineClient

	opMu              sync.Mutex
	lockCalls         int
	unlockKeyCalls    int
	unlockPassSeen    [][]byte
	unlockRawSlices   [][]byte
	upsertReqs        []engine.UpsertManagedNodeBundleRequest
	upsertErr         error
	updateNodeReqs    []engine.NodeMutationRequest
	deleteReqs        []engine.DeleteAssetRequest
	probeTargets      []string
	probeAllowAdHoc   bool
	dockerTargets     []string
	dockerAllowAdHoc  bool
	lastLogTarget     engine.LogTarget
	vaultDoneCh       chan string
	upsertDoneCh      chan string
	deleteDoneCh      chan string
	probeDoneCh       chan string
	batchTagDoneCh    chan string
	dockerListDoneCh  chan string
	dockerReleaseCh   chan struct{}
	dockerReleaseOnce sync.Once
	logTargetCh       chan engine.LogTarget
}

var (
	_ tui.EngineClient           = (*fullP4FakeEngine)(nil)
	_ tui.InventoryClient        = (*fullP4FakeEngine)(nil)
	_ tui.InventoryMutatorClient = (*fullP4FakeEngine)(nil)
	_ tui.ShellProbeClient       = (*fullP4FakeEngine)(nil)
	_ tui.VaultControlClient     = (*fullP4FakeEngine)(nil)
	_ tui.ObservabilityClient    = (*fullP4FakeEngine)(nil)
	_ tui.DockerContainerClient  = (*fullP4FakeEngine)(nil)
)

func newFullP4FakeEngine(t *testing.T) *fullP4FakeEngine {
	t.Helper()
	base := newSampleFakeEngine(t)
	h2ID, _ := inventory.ParseHostID("host-2")
	ep2, _ := netaddr.ParseEndpoint("10.1.0.6:22")
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})
	n2ID, _ := inventory.ParseNodeID("web-02")
	tagOld, _ := inventory.ParseTag("legacy")
	n2, _ := inventory.NewNode(inventory.NodeSpec{
		ID: n2ID, HostRef: h2ID, IdentityRef: algebraic.Some(base.idents[0].ID()),
		Tags: []inventory.Tag{tagOld}, Origin: inventory.NewOriginManaged(),
	})
	base.hosts = append(base.hosts, h2)
	base.nodes = append(base.nodes, n2)
	fe := &fullP4FakeEngine{
		fakeEngineClient: base,
		vaultDoneCh:      make(chan string, 8),
		upsertDoneCh:     make(chan string, 8),
		deleteDoneCh:     make(chan string, 8),
		probeDoneCh:      make(chan string, 8),
		batchTagDoneCh:   make(chan string, 8),
		dockerListDoneCh: make(chan string, 8),
		dockerReleaseCh:  make(chan struct{}),
		logTargetCh:      make(chan engine.LogTarget, 8),
	}
	base.onLogs = func(_ context.Context, req engine.LogStreamRequest) (engine.LogStreamResult, error) {
		fe.opMu.Lock()
		fe.lastLogTarget = req.Target
		fe.opMu.Unlock()
		fe.logTargetCh <- req.Target
		return algebraic.Zero[engine.LogStreamResult](), nil
	}
	return fe
}

func (f *fullP4FakeEngine) VaultLock(_ context.Context, _ engine.VaultOpRequest) error {
	f.opMu.Lock()
	f.lockCalls++
	f.opMu.Unlock()
	f.vaultDoneCh <- "lock"
	return nil
}

func (f *fullP4FakeEngine) VaultUnlockFromBytes(_ context.Context, _ engine.VaultOpRequest, rawPassphrase []byte) error {
	copied := slices.Clone(rawPassphrase)
	f.opMu.Lock()
	f.unlockPassSeen = append(f.unlockPassSeen, copied)
	f.unlockRawSlices = append(f.unlockRawSlices, rawPassphrase)
	f.opMu.Unlock()
	f.vaultDoneCh <- "unlock_bytes"
	return nil
}

func (f *fullP4FakeEngine) VaultUnlockWithKeyFile(_ context.Context, _ engine.VaultOpRequest) error {
	f.opMu.Lock()
	f.unlockKeyCalls++
	f.opMu.Unlock()
	f.vaultDoneCh <- "unlock_keyfile"
	return nil
}

func (f *fullP4FakeEngine) UpsertManagedNodeBundle(_ context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error) {
	f.opMu.Lock()
	f.upsertReqs = append(f.upsertReqs, req)
	err := f.upsertErr
	f.opMu.Unlock()
	f.upsertDoneCh <- req.Node.ID().String()
	return algebraic.Zero[engine.MutationResult](), err
}

func (f *fullP4FakeEngine) UpdateNode(_ context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error) {
	f.opMu.Lock()
	f.updateNodeReqs = append(f.updateNodeReqs, req)
	f.opMu.Unlock()
	f.batchTagDoneCh <- req.Node.ID().String()
	return algebraic.Zero[engine.MutationResult](), nil
}

func (f *fullP4FakeEngine) DeleteNode(_ context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	f.opMu.Lock()
	f.deleteReqs = append(f.deleteReqs, req)
	f.opMu.Unlock()
	f.deleteDoneCh <- req.ID
	return algebraic.Zero[engine.MutationResult](), nil
}

func (f *fullP4FakeEngine) ProbeShell(_ context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error) {
	f.opMu.Lock()
	f.probeTargets = append(f.probeTargets, req.TargetSpec)
	f.probeAllowAdHoc = req.AllowAdHocRules
	f.opMu.Unlock()
	f.probeDoneCh <- req.TargetSpec
	return algebraic.Zero[engine.ShellProbeResult](), nil
}

func (f *fullP4FakeEngine) releaseDockerList() {
	f.dockerReleaseOnce.Do(func() { close(f.dockerReleaseCh) })
}

func (f *fullP4FakeEngine) ListDockerContainers(ctx context.Context, req engine.ListDockerContainersRequest) (engine.ListDockerContainersResult, error) {
	f.opMu.Lock()
	f.dockerTargets = append(f.dockerTargets, req.TargetSpec)
	f.dockerAllowAdHoc = req.AllowAdHocRules
	f.opMu.Unlock()
	f.dockerListDoneCh <- req.TargetSpec
	select {
	case <-f.dockerReleaseCh:
	case <-ctx.Done():
	}
	return algebraic.Zero[engine.ListDockerContainersResult](), nil
}

func TestModel_AdaptiveLightDarkThemeSwitch(t *testing.T) {
	m := tui.NewModel(tui.ModelOptions{InitialWidth: 100, InitialHeight: 30})
	if !m.IsDarkTheme() {
		t.Fatalf("默认应为深色主题")
	}
	m = sendMsgToModel(m, tea.BackgroundColorMsg{Color: color.RGBA{R: 255, G: 255, B: 255, A: 255}})
	if m.IsDarkTheme() {
		t.Fatalf("浅色背景消息应切换至浅色主题")
	}
	if !strings.Contains(m.View().Content, "XOps") {
		t.Fatalf("浅色主题视图渲染异常")
	}
	m = sendMsgToModel(m, tea.BackgroundColorMsg{Color: color.RGBA{R: 0, G: 0, B: 0, A: 255}})
	if !m.IsDarkTheme() {
		t.Fatalf("深色背景消息应切回深色主题")
	}
}

func TestModel_MetricsProgressBarsPauseAndSortPIDOrder(t *testing.T) {
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewMetrics, InitialWidth: 120, InitialHeight: 36})
	frame1 := engine.HostMetricsFrame{
		NodeID:     "app-01",
		Hostname:   "app-prod",
		CPUPercent: 42.0,
		MemPercent: 75.0,
		MemUsed:    6144,
		MemTotal:   8192,
		Uptime:     algebraic.FromStdDuration(time.Hour),
		Disks:      []engine.DiskMetric{{Mount: "/", UsedPercent: 91.0}},
		Processes: []engine.ProcessMetric{
			{PID: 500, User: "root", CPUPercent: 10.0, MemPercent: 30.0, Command: "java-svc"},
			{PID: 100, User: "www", CPUPercent: 80.0, MemPercent: 10.0, Command: "nginx-worker"},
		},
	}
	m = sendMsgToModel(m, tui.MetricsFrameMsg{Target: "app-01", Frame: frame1})
	content := m.View().Content
	if !strings.Contains(content, "█") || !strings.Contains(content, "░") {
		t.Fatalf("指标视图缺少可视化 Unicode 进度条:\n%s", content)
	}
	if strings.Index(content, "nginx-worker") > strings.Index(content, "java-svc") {
		t.Fatalf("默认 CPU 降序进程顺序错误:\n%s", content)
	}

	m = pressKey(m, tea.KeyPressMsg{Code: 'o', Text: "o"})
	if !m.MetricsSortAsc() {
		t.Fatalf("按 o 应切换为升序")
	}
	contentAsc := m.View().Content
	if strings.Index(contentAsc, "java-svc") > strings.Index(contentAsc, "nginx-worker") {
		t.Fatalf("CPU 升序进程顺序错误:\n%s", contentAsc)
	}

	m = pressKey(m, tea.KeyPressMsg{Code: 's', Text: "s"})
	m = pressKey(m, tea.KeyPressMsg{Code: 's', Text: "s"})
	contentPID := m.View().Content
	if strings.Index(contentPID, "nginx-worker") > strings.Index(contentPID, "java-svc") {
		t.Fatalf("PID 升序进程顺序错误:\n%s", contentPID)
	}

	m = pressKey(m, tea.KeyPressMsg{Code: 'p', Text: "p"})
	if !m.MetricsPaused() {
		t.Fatalf("按 p 应暂停指标显示")
	}
	frame2 := frame1
	frame2.CPUPercent = 99.0
	m = sendMsgToModel(m, tui.MetricsFrameMsg{Target: "app-01", Frame: frame2})
	if got, ok := m.LatestMetricsFrame(); !ok || got.CPUPercent != 42.0 {
		t.Fatalf("暂停态不得覆盖最新展示帧: ok=%v cpu=%.1f", ok, got.CPUPercent)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if m.MetricsPaused() {
		t.Fatalf("按 Space 应恢复指标显示")
	}
	m = sendMsgToModel(m, tui.MetricsFrameMsg{Target: "app-01", Frame: frame2})
	if got, ok := m.LatestMetricsFrame(); !ok || got.CPUPercent != 99.0 {
		t.Fatalf("恢复后应正常接收新帧: ok=%v cpu=%.1f", ok, got.CPUPercent)
	}
}

func TestModel_HostsMultiSelectReadOnlyRejectConflictAndBilingualModals(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := buildSampleInventoryItems(t)
	hosts = append(hosts, tui.HostItem{
		NodeID: "adhoc-01", TargetSpec: "10.9.0.1:22", HostID: "adhoc-01", Endpoint: "10.9.0.1:22",
		Origin: "adhoc", IsManagedNode: false, IsStandaloneHost: false,
	})
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-5", Hosts: hosts})

	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if got := m.SelectedNodeIDs(); !slices.Equal(got, []string{"db-01"}) {
		t.Fatalf("Space 单选失配: got=%v", got)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'a', Text: "a"})
	if got := m.SelectedNodeIDs(); !slices.Equal(got, []string{"db-01", "web-01"}) {
		t.Fatalf("a 全选应仅覆盖托管节点: got=%v", got)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'v', Text: "v"})
	if len(m.SelectedNodeIDs()) != 0 {
		t.Fatalf("全选后按 v 反选应清空: got=%v", m.SelectedNodeIDs())
	}

	m = pressKey(m, tea.KeyPressMsg{Code: 'j', Text: "j"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'j', Text: "j"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	if m.NodeFormActive() || !strings.Contains(m.View().Content, "read-only") {
		t.Fatalf("只读非托管节点不得打开编辑表单且应展示只读错误:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if m.ConfirmModalActive() {
		t.Fatalf("只读非托管节点不得打开删除确认弹窗")
	}

	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	if !m.NodeFormActive() {
		t.Fatalf("按 n 应打开新建节点表单")
	}
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{Kind: tui.NodeMutationSave, Target: "api-01", Err: engine.ErrRevisionConflict})
	if !m.NodeFormActive() {
		t.Fatalf("CAS 冲突后必须保留表单供重试")
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	for _, r := range "UltraSecret99" {
		m = pressKey(m, tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	vModal := m.View().Content
	if strings.Contains(vModal, "UltraSecret99") || !strings.Contains(vModal, "*************") {
		t.Fatalf("Vault 掩码弹窗不得暴露明文且须渲染星号:\n%s", vModal)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.VaultModalActive() || m.VaultModalByteLen() != 0 {
		t.Fatalf("Esc 关闭 Vault 弹窗后口令缓冲必须清零")
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	if m.Locale() != domi18n.LocaleZh || !strings.Contains(m.View().Content, "1:主机") {
		t.Fatalf("大写 L 热切中文失败")
	}
}

func TestModel_LogsSearchFilterHighlightNavAndANSISanitization(t *testing.T) {
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewLogs, InitialWidth: 120, InitialHeight: 30, InitialTarget: "app-01"})
	m = sendMsgToModel(m, tui.LogChunkMsg{Target: "app-01", Stream: events.OutputStreamStdout, Text: "\x1b[31mERROR\x1b[0m \x1b]0;hijack\x07disk full"})
	m = sendMsgToModel(m, tui.LogChunkMsg{Target: "app-01", Stream: events.OutputStreamStdout, Text: "INFO healthy"})
	m = sendMsgToModel(m, tui.LogChunkMsg{Target: "app-01", Stream: events.OutputStreamStderr, Text: "error retry failed"})

	for _, k := range []tea.KeyPressMsg{
		{Code: '/', Text: "/"}, {Code: 'e', Text: "e"}, {Code: 'r', Text: "r"},
		{Code: 'r', Text: "r"}, {Code: 'o', Text: "o"}, {Code: 'r', Text: "r"},
		{Code: tea.KeyEnter},
	} {
		m = pressKey(m, k)
	}
	vFiltered := m.View().Content
	if strings.Contains(vFiltered, "INFO healthy") {
		t.Fatalf("开启 filter-only 时不应显示不匹配行:\n%s", vFiltered)
	}
	if strings.Contains(vFiltered, "hijack") || strings.Contains(vFiltered, "\x1b]0;") {
		t.Fatalf("日志视图未剥离恶意 OSC 转义序列:\n%q", vFiltered)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'f', Text: "f"})
	if m.LogFilterOnly() || !strings.Contains(m.View().Content, "INFO healthy") {
		t.Fatalf("按 f 关闭 filter-only 后应展示全部日志行")
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'N', Text: "N"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'h', Text: "h"})
	if m.LogHighlight() {
		t.Fatalf("按 h 应关闭高亮")
	}
}

func sendTextKeys(ch chan<- tea.Msg, s string) {
	for _, r := range s {
		ch <- tea.KeyPressMsg{Code: r, Text: string(r)}
	}
}

func driveP4VaultAndProbeFlow(t *testing.T, eng *fullP4FakeEngine, extMsgs chan<- tea.Msg) {
	t.Helper()
	extMsgs <- tea.KeyPressMsg{Code: 'l', Mod: tea.ModCtrl}
	if got := <-eng.vaultDoneCh; got != "lock" {
		t.Errorf("Ctrl+L 期望 lock，实际=%q", got)
	}
	extMsgs <- tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	sendTextKeys(extMsgs, "Pass!23")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	if got := <-eng.vaultDoneCh; got != "unlock_bytes" {
		t.Errorf("Ctrl+U 口令提交期望 unlock_bytes，实际=%q", got)
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}
	extMsgs <- tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	if got := <-eng.vaultDoneCh; got != "unlock_keyfile" {
		t.Errorf("Ctrl+U+Tab 期望 unlock_keyfile，实际=%q", got)
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}
	extMsgs <- tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}
	if got := <-eng.probeDoneCh; got != "app-01" {
		t.Errorf("Ctrl+T 探测目标期望 app-01，实际=%q", got)
	}
}

func driveP4CRUDTagAndLogsFlow(t *testing.T, eng *fullP4FakeEngine, extMsgs chan<- tea.Msg) {
	t.Helper()
	extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
	sendTextKeys(extMsgs, "db-99")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTextKeys(extMsgs, "10.9.9.9:2222")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTextKeys(extMsgs, "ops")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	if got := <-eng.upsertDoneCh; got != "db-99" {
		t.Errorf("UpsertManagedNodeBundle 目标期望 db-99，实际=%q", got)
	}
	<-eng.listCalledCh
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}

	extMsgs <- tea.KeyPressMsg{Code: 'a', Text: "a"}
	extMsgs <- tea.KeyPressMsg{Code: 'g', Text: "g"}
	sendTextKeys(extMsgs, "tier1")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTextKeys(extMsgs, "legacy")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	gotTagged := []string{<-eng.batchTagDoneCh, <-eng.batchTagDoneCh}
	slices.Sort(gotTagged)
	if !slices.Equal(gotTagged, []string{"app-01", "web-02"}) {
		t.Errorf("批量标签更新节点失配: got=%v", gotTagged)
	}
	<-eng.listCalledCh
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}

	extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
	extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
	if got := <-eng.deleteDoneCh; got != "app-01" {
		t.Errorf("DeleteNode 目标期望 app-01，实际=%q", got)
	}
	<-eng.listCalledCh
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}

	extMsgs <- tea.KeyPressMsg{Code: '3', Text: "3"}
	extMsgs <- tea.KeyPressMsg{Code: 'c', Text: "c"}
	if got := <-eng.dockerListDoneCh; got != "app-01" {
		t.Errorf("ListDockerContainers 目标期望 app-01，实际=%q", got)
	}
	extMsgs <- tui.DockerContainersMsg{
		Target:     "app-01",
		Containers: []engine.DockerContainerSummary{{ID: "aaa111", Name: "api-gw", Image: "envoy:1", Status: "Up"}},
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	lt := <-eng.logTargetCh
	eng.releaseDockerList()
	if lt.Kind() != engine.LogTargetDocker || lt.Container() != "api-gw" {
		t.Errorf("Docker 日志目标失配: kind=%v container=%q", lt.Kind(), lt.Container())
	}
}

func assertP4ControllerRecordedState(t *testing.T, eng *fullP4FakeEngine) {
	t.Helper()
	eng.opMu.Lock()
	defer eng.opMu.Unlock()
	if len(eng.unlockPassSeen) != 1 || string(eng.unlockPassSeen[0]) != "Pass!23" {
		t.Fatalf("VaultUnlockFromBytes 收到的口令字节失配: %q", eng.unlockPassSeen)
	}
	for i, b := range eng.unlockRawSlices[0] {
		if b != 0 {
			t.Fatalf("VaultUnlockFromBytes 返回后控制器未清零口令切片: idx=%d val=%d", i, b)
		}
	}
	if len(eng.upsertReqs) != 1 || eng.upsertReqs[0].Host.Endpoint().String() != "10.9.9.9:2222" || !eng.upsertReqs[0].GCUnreferencedOldSecrets {
		t.Fatalf("UpsertManagedNodeBundle 请求异常: %+v", eng.upsertReqs)
	}
	if len(eng.deleteReqs) != 1 || !eng.deleteReqs[0].PruneOrphanedEntities || !eng.deleteReqs[0].DeleteUnusedSecrets {
		t.Fatalf("DeleteNode 必须启用 PruneOrphanedEntities 与 DeleteUnusedSecrets: %+v", eng.deleteReqs)
	}
	if len(eng.updateNodeReqs) != 2 || eng.lockCalls != 1 || eng.unlockKeyCalls != 1 {
		t.Fatalf("控制操作计数异常: update=%d lock=%d keyfile=%d", len(eng.updateNodeReqs), eng.lockCalls, eng.unlockKeyCalls)
	}
	if !eng.probeAllowAdHoc || !eng.dockerAllowAdHoc {
		t.Fatalf("ProbeShell 与 ListDockerContainers 必须置正向 AllowAdHocRules=true: probe=%v docker=%v",
			eng.probeAllowAdHoc, eng.dockerAllowAdHoc)
	}
}

func TestRun_Controller_VaultCRUDProbeDeleteBatchTagAndDockerLogs_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFullP4FakeEngine(t)
	defer eng.releaseDockerList()
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	var out bytes.Buffer
	runErrCh := make(chan error, 1)

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error {
			runErrCh <- tui.Run(context.Background(), bindFullP4(tui.Config{
				Output: &out, DisableInput: true, DisableRenderer: true,
				DisableAltScreen: true, DisableSignalHandler: true, InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng))
			return nil
		}); err != nil {
			return err
		}

		<-eng.listCalledCh
		driveP4VaultAndProbeFlow(t, eng, extMsgs)
		driveP4CRUDTagAndLogsFlow(t, eng, extMsgs)
		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("tui.Run 返回错误: %v", runErr)
	}
	assertP4ControllerRecordedState(t, eng)
}

func TestModel_UnsupportedOptionalClientsReturnStructuredErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	eng := newSampleFakeEngine(t)
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 8)
	var out bytes.Buffer
	runErrCh := make(chan error, 1)
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error {
			runErrCh <- tui.Run(context.Background(), bindFakeBase(tui.Config{
				Output: &out, DisableInput: true, DisableRenderer: true,
				DisableAltScreen: true, DisableSignalHandler: true, InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng))
			return nil
		}); err != nil {
			return err
		}
		<-eng.listCalledCh
		extMsgs <- tea.KeyPressMsg{Code: 'l', Mod: tea.ModCtrl}
		extMsgs <- tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}
		extMsgs <- tea.KeyPressMsg{Code: '3', Text: "3"}
		extMsgs <- tea.KeyPressMsg{Code: 'c', Text: "c"}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}
		extMsgs <- tea.KeyPressMsg{Code: 'q', Text: "q"}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("不支持可选接口的基础 EngineClient 必须安全降级零崩溃: %v", runErr)
	}
}

func TestModel_LiveChineseAllFiveModalsMetricsSanitizeAndLogScrollClamp(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	hosts := []tui.HostItem{
		{NodeID: "app-01", TargetSpec: "app-01", HostID: "h-1", DirectIdentityID: algebraic.Some("id-1"), Endpoint: "10.0.0.1:22", User: "ops", Origin: "managed", IsManagedNode: true},
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 20, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts})

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	if m.Locale() != domi18n.LocaleZh {
		t.Fatalf("按 L 应切换为简体中文，实际=%s", m.Locale())
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	if !strings.Contains(m.View().Content, "解锁凭据库") {
		t.Fatalf("Vault 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	if !strings.Contains(m.View().Content, "新建托管节点") {
		t.Fatalf("NodeForm 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if !strings.Contains(m.View().Content, "确认删除托管节点") {
		t.Fatalf("ConfirmModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'g', Text: "g"})
	if !strings.Contains(m.View().Content, "批量更新标签") {
		t.Fatalf("BatchTagModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: '3', Text: "3"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'l', Text: "l"})
	if !strings.Contains(m.View().Content, "选择日志源") {
		t.Fatalf("LogSourceModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: '2', Text: "2"})
	m = sendMsgToModel(m, tui.MetricsFrameMsg{
		Target: "app-01",
		Frame: engine.HostMetricsFrame{
			NodeID:     "app-01",
			Hostname:   "host-\x1b]0;evil-host\x07\u202eok",
			CPUPercent: 12.5,
			MemPercent: 34.0,
			Uptime:     algebraic.FromStdDuration(time.Minute),
			Disks: []engine.DiskMetric{
				{Mount: "/data\x1b[31m\u202e", UsedPercent: 40},
			},
			Processes: []engine.ProcessMetric{
				{PID: 42, User: "root\x1b]0;u\x07\u202e", CPUPercent: 5, MemPercent: 2, Command: "nginx\u009b2J"},
			},
		},
	})
	m = sendMsgToModel(m, tui.ProjectionViewMsg{
		View: tui.ProjectionView{
			Valid:   true,
			Version: 1,
			Metrics: []engine.MetricPoint{{Key: "k1", NodeID: "app-01", Name: "cpu\x1b[31m_util\x1b[0m", Value: 12.5, Unit: "%\u202e"}},
		},
	})
	mv := m.View().Content
	if strings.Contains(mv, "evil-host") || strings.Contains(mv, "\x1b]0;") || strings.ContainsAny(mv, "\u202e\u009b") {
		t.Fatalf("Metrics 视图未清洗远端恶意转义或 Bidi 字符:\n%q", mv)
	}

	m = pressKey(m, tea.KeyPressMsg{Code: '3', Text: "3"})
	for i := range 25 {
		m = sendMsgToModel(m, tui.LogChunkMsg{
			Target: "app-01",
			Stream: events.OutputStreamStdout,
			Text:   "line-" + string(rune('A'+i)),
		})
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'G', Text: "G"})
	bottomView := m.View().Content
	if !strings.Contains(bottomView, "line-Y") {
		t.Fatalf("按 G 跳底应展示末尾行 line-Y:\n%s", bottomView)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'k', Text: "k"})
	afterUp := m.View().Content
	if strings.Contains(afterUp, "line-Y") {
		t.Fatalf("按 G 后按 1 次 k 必须立刻向上滚出末尾行 line-Y（logScroll 未夹紧）:\n%s", afterUp)
	}
}
