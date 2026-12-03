package tuiform_test

import (
	"bytes"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func typeText(send func(tea.KeyPressMsg), s string) {
	for _, r := range s {
		send(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func TestMaskedInputModal_PureBytesZeroingOnSubmit(t *testing.T) {
	var vm tuiform.MaskedInputModal
	vm.Open("default")
	if !vm.Active() || vm.UseKeyFile() || vm.ByteLen() != 0 {
		t.Fatalf("打开弹窗初始态异常")
	}

	// 空口令提交必须失败关闭，保持弹窗打开。
	if out, payload := vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter}); out != tuiform.ModalNone || payload != nil {
		t.Fatalf("空口令提交应被拒绝: out=%v payload=%v", out, payload)
	}
	if id, ok := domi18n.ErrorID(vm.Err()); !ok || id != i18n.KeyTUIErrVaultPassphraseEmpty {
		t.Fatalf("空口令错误键失配: ok=%v id=%q err=%v", ok, id, vm.Err())
	}

	// 输入含多字节 UTF-8 字符的口令并退格一次，验证按 rune 计数与星号掩码（绝不暴露明文）。
	typeText(func(k tea.KeyPressMsg) { vm.HandleKey(k) }, "s3crét🔑")
	if vm.RuneCount() != 7 || vm.MaskedDisplay() != "*******" {
		t.Fatalf("多字节 UTF-8 掩码计数异常: runes=%d masked=%q", vm.RuneCount(), vm.MaskedDisplay())
	}
	vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	if vm.RuneCount() != 6 || vm.MaskedDisplay() != "******" {
		t.Fatalf("UTF-8 退格后掩码计数异常: runes=%d masked=%q", vm.RuneCount(), vm.MaskedDisplay())
	}

	// 提交时返回独立 []byte 副本且内部缓冲立刻清零。
	out, payload := vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	defer clear(payload)
	if out != tuiform.ModalSubmitted || !bytes.Equal(payload, []byte("s3crét")) {
		t.Fatalf("提交载荷异常: out=%v got=%q", out, string(payload))
	}
	if vm.ByteLen() != 0 || vm.RuneCount() != 0 || vm.MaskedDisplay() != "" {
		t.Fatalf("提交后内部口令缓冲必须立即清零: bytes=%d", vm.ByteLen())
	}
	vm.SetResult(nil)
	if vm.Active() {
		t.Fatalf("成功结果后弹窗应关闭")
	}
}

func TestMaskedInputModal_ZeroingOnTabAndEsc(t *testing.T) {
	var vm tuiform.MaskedInputModal
	vm.Open("")
	typeText(func(k tea.KeyPressMsg) { vm.HandleKey(k) }, "top-secret")
	if vm.ByteLen() == 0 {
		t.Fatalf("输入后缓冲应非空")
	}
	vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if !vm.UseKeyFile() || vm.ByteLen() != 0 {
		t.Fatalf("Tab 切至 key_file 模式必须清零口令缓冲: useKeyFile=%v bytes=%d", vm.UseKeyFile(), vm.ByteLen())
	}
	if kfOut, kfPayload := vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter}); kfOut != tuiform.ModalSubmitKeyFile || kfPayload != nil {
		t.Fatalf("key_file 提交异常: out=%v payload=%v", kfOut, kfPayload)
	}
	vm.Open("")
	typeText(func(k tea.KeyPressMsg) { vm.HandleKey(k) }, "cancel-me")
	if cOut, cPayload := vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape}); cOut != tuiform.ModalCanceled || cPayload != nil || vm.Active() || vm.ByteLen() != 0 {
		t.Fatalf("Esc 取消必须关闭弹窗并清零缓冲: out=%v active=%v bytes=%d", cOut, vm.Active(), vm.ByteLen())
	}
}

func TestNodeForm_CreateEditValidationAndProbeTarget(t *testing.T) {
	var nf tuiform.NodeForm
	nf.OpenCreate()
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "api-01")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.20.0.5") // 自动补齐 :22
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "deploy")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // AuthMode -> right -> private_key
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Credential
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "~/.ssh/id_ed25519")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Aliases
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "api-primary")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Tags
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "prod,blue")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Group
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "backend")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Privilege -> right x2 -> sudo-nopass
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Profiles
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "prod-bastion,base-corp")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}) // Description
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "primary api")

	if got := nf.ProbeTarget(); got != "deploy@10.20.0.5:22" {
		t.Fatalf("新建态 ProbeTarget 期望 deploy@10.20.0.5:22，实际=%q", got)
	}
	if out := nf.HandleKey(tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}); out != tuiform.ModalProbeRequested {
		t.Fatalf("Ctrl+T 期望触发 ModalProbeRequested，实际=%v", out)
	}
	nf.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusProbeOK), nil)

	bundle, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle 失败: %v", err)
	}
	ident, hasIdent := bundle.Identity.Get()
	if !hasIdent || bundle.Node.ID().String() != "api-01" || bundle.Host.Endpoint().String() != "10.20.0.5:22" || ident.User().String() != "deploy" {
		t.Fatalf("三实体核心字段失配: node=%s ep=%s hasIdent=%v user=%s", bundle.Node.ID(), bundle.Host.Endpoint(), hasIdent, ident.User())
	}
	if gotProfs := bundle.Node.Profiles(); len(gotProfs) != 2 || gotProfs[0].String() != "prod-bastion" || gotProfs[1].String() != "base-corp" {
		t.Fatalf("Profiles 顺序或内容失配: %v", gotProfs)
	}
	if bundle.Node.OriginKind() != option.OriginManaged {
		t.Fatalf("新建节点来源期望 managed，实际=%s", bundle.Node.OriginKind())
	}
	priv, hasPriv := bundle.Node.Privilege().Get()
	if !hasPriv || priv.Method() != inventory.PrivilegePolicySudo || !priv.NonInteractive() {
		t.Fatalf("提权策略期望 sudo non-interactive，实际 has=%v priv=%v", hasPriv, priv)
	}

	// 编辑回填：保留既有 HostID/IdentityID、Profiles 与分离 group- 标签。
	items := tuiform.BuildHostItemsFromEntities([]inventory.Host{bundle.Host}, []inventory.Identity{ident}, []inventory.Node{bundle.Node})
	nf.OpenEdit(items[0])
	if !nf.IsEdit() || nf.Value(tuiform.NodeFieldGroup) != "backend" || nf.Value(tuiform.NodeFieldProfiles) != "prod-bastion,base-corp" || nf.ProbeTarget() != "api-01" {
		t.Fatalf("OpenEdit 回填异常: edit=%v group=%q profiles=%q probe=%q",
			nf.IsEdit(), nf.Value(tuiform.NodeFieldGroup), nf.Value(tuiform.NodeFieldProfiles), nf.ProbeTarget())
	}
	// 验证无效表单字段返回结构化 KeyTUIErrNodeFormField。
	nf.OpenCreate()
	if _, err := nf.BuildBundle(); err == nil {
		t.Fatalf("空白表单 BuildBundle 必须失败关闭")
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeyTUIErrNodeFormField {
		t.Fatalf("无效字段错误键期望 KeyTUIErrNodeFormField，实际 ok=%v id=%q err=%v", ok, id, err)
	}
}

func TestConfirmBatchTagAndLogSourceModals(t *testing.T) {
	var cm tuiform.ConfirmModal
	cm.Open("db-01")
	if cm.HandleKey(tea.KeyPressMsg{Code: 'n', Text: "n"}) != tuiform.ModalCanceled || cm.Active() {
		t.Fatalf("ConfirmModal 按 n 应取消关闭")
	}
	cm.Open("db-01")
	if cm.HandleKey(tea.KeyPressMsg{Code: 'y', Text: "y"}) != tuiform.ModalSubmitted {
		t.Fatalf("ConfirmModal 按 y 应提交")
	}

	var bm tuiform.BatchTagModal
	bm.Open([]string{"db-01", "web-01"})
	if _, _, err := bm.ParseChanges(); err == nil {
		t.Fatalf("空增删标签必须报错")
	}
	typeText(func(k tea.KeyPressMsg) { bm.HandleKey(k) }, "canary")
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { bm.HandleKey(k) }, "legacy")
	add, rem, err := bm.ParseChanges()
	if err != nil || len(add) != 1 || len(rem) != 1 || add[0].String() != "canary" || rem[0].String() != "legacy" {
		t.Fatalf("BatchTagModal 解析异常: add=%v rem=%v err=%v", add, rem, err)
	}

	var lm tuiform.LogSourceModal
	lm.Open("web-01", "/var/log/nginx/access.log", tuiform.LogSourceManualPath)
	lt, label, err := lm.BuildTarget()
	if err != nil || !lt.IsValid() || label != "/var/log/nginx/access.log" {
		t.Fatalf("手动日志路径构造失败: label=%q err=%v", label, err)
	}
	if out := lm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab}); out != tuiform.ModalReloadDocker {
		t.Fatalf("切到 Docker 选项卡应触发异步加载: out=%v", out)
	}
	lm.SetDockerResult([]engine.DockerContainerSummary{
		{ID: "abcdef123456", Name: "nginx-proxy", Image: "nginx:1.27", Status: "Up 2h"},
		{ID: "987654fedcba", Name: "redis-cache", Image: "redis:7", Status: "Up 1h"},
	}, nil)
	lm.HandleKey(tea.KeyPressMsg{Code: 'j', Text: "j"})
	dt, dLabel, err := lm.BuildTarget()
	if err != nil || !dt.IsValid() || !strings.Contains(dLabel, "redis-cache") {
		t.Fatalf("Docker 容器日志目标构造失败: label=%q err=%v", dLabel, err)
	}
}
