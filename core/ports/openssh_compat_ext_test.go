package ports_test

import (
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestOpenSSHCompatSnapshotJSONCodecs 验证 ADR-019 新增诊断、Mux 元信息与活跃通道快照的确定性 JSON v2 编解码与不变量。
func TestOpenSSHCompatSnapshotJSONCodecs(t *testing.T) {
	verifyDiagnosticRecordCodecs(t)
	verifyMuxConnInfoCodecs(t)
	verifyActiveChannelSnapshotCodecs(t)
	verifyMuxControlActionCompatCodecs(t)
}

func verifyDiagnosticRecordCodecs(t *testing.T) {
	t.Helper()
	tid, err := security.ParseTraceID("trace-diag-01")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	minimal, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:   ports.DiagnosticLevelMin,
		Scope:   "dial",
		Message: "connecting to host",
	})
	if err != nil || minimal.Level() != 1 || minimal.Scope() != "dial" || minimal.Message() != "connecting to host" || !minimal.TraceID().IsNone() || minimal.HostLabel() != "" {
		t.Fatalf("NewDiagnosticRecord(minimal) 异常: (%+v, %v)", minimal, err)
	}
	rawMin := assertJSONRoundTrip(t, "DiagnosticRecord(minimal)", minimal,
		`{"level":0,"scope":"dial","message":"x"}`,
		`{"level":4,"scope":"dial","message":"x"}`,
		`{"level":1,"scope":"","message":"x"}`,
		`{"level":1,"scope":"bad scope","message":"x"}`,
		`{"level":1,"scope":"dial","message":""}`,
		`{"level":1,"scope":"dial","message":"bad\u001b[31m"}`,
		`{"level":1,"scope":"dial","host_label":"bad\nlabel","message":"ok"}`,
		`{"level":1,"scope":"dial","trace_id":"","message":"ok"}`,
		`{"level":1,"scope":"dial","message":"ok","extra":1}`,
	)
	if strings.Contains(string(rawMin), "trace_id") || strings.Contains(string(rawMin), "host_label") {
		t.Fatalf("最小 DiagnosticRecord 须经 omitzero 省略可选字段: %s", rawMin)
	}
	full, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     ports.DiagnosticLevelMax,
		Scope:     "auth.publickey",
		TraceID:   algebraic.Some(tid),
		HostLabel: "prod-web-01",
		Message:   "offering ed25519 key",
	})
	if err != nil || full.Equal(minimal) || full.HostLabel() != "prod-web-01" {
		t.Fatalf("NewDiagnosticRecord(full) 异常: (%+v, %v)", full, err)
	}
	if gotTID, ok := full.TraceID().Get(); !ok || !gotTID.Equal(tid) {
		t.Fatalf("DiagnosticRecord.TraceID 异常: (%v, %v)", gotTID, ok)
	}
	assertJSONRoundTrip(t, "DiagnosticRecord(full)", full)
}

func verifyMuxConnInfoCodecs(t *testing.T) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("192.0.2.20:22")
	u, _ := option.ParseUsername("ops")
	dig := plan.HopDigestFromSHA256(sha256.Sum256([]byte("mux-hop-digest")))
	persist10m, err := option.TimeoutControlPersist(algebraic.FromStdDuration(10 * time.Minute))
	if err != nil {
		t.Fatalf("TimeoutControlPersist: %v", err)
	}
	baseValidJSON := func(extra string) string {
		return `{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"` + dig.String() + `","uptime":"0s","idle":"0s"` + extra + `}`
	}
	infoUnset, err := ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID: 42, Endpoint: ep, HopCount: 1, HopDigest: dig,
		Uptime: algebraic.FromStdDuration(0), Idle: algebraic.FromStdDuration(0),
	})
	if err != nil || infoUnset.MasterPID() != 42 || !infoUnset.Persist().IsUnset() || !infoUnset.User().IsNone() {
		t.Fatalf("NewMuxConnInfo(unset) 异常: (%+v, %v)", infoUnset, err)
	}
	rawUnset := assertJSONRoundTrip(t, "MuxConnInfo(unset)", infoUnset,
		`{"master_pid":0,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"`+dig.String()+`","uptime":"1s","idle":"0s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":0,"hop_digest":"`+dig.String()+`","uptime":"1s","idle":"0s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":65,"hop_digest":"`+dig.String()+`","uptime":"1s","idle":"0s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"`+dig.String()+`","uptime":"-1s","idle":"0s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"`+dig.String()+`","uptime":"1s","idle":"-1s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"`+dig.String()+`","uptime":"1s","idle":"2s"}`,
		`{"master_pid":42,"endpoint":"192.0.2.20:22","hop_count":1,"hop_digest":"`+dig.String()+`","uptime":"1s"}`,
		baseValidJSON(`,"persist":"no","persist_remaining":"1m"`),
		baseValidJSON(`,"persist":"yes","persist_remaining":"1m"`),
		baseValidJSON(`,"persist":"10m","persist_remaining":"-1s"`),
		baseValidJSON(`,"persist":"10m","persist_remaining":"11m"`),
		baseValidJSON(`,"extra":1`),
	)
	if strings.Contains(string(rawUnset), `"persist"`) || strings.Contains(string(rawUnset), `"user"`) {
		t.Fatalf("未设 Persist/User 时须省略对应 JSON 字段: %s", rawUnset)
	}
	for _, tc := range []struct {
		name string
		spec ports.MuxConnInfoSpec
	}{
		{"persist_no", ports.MuxConnInfoSpec{
			MasterPID: 100, Endpoint: ep, User: algebraic.Some(u), HopCount: 2, HopDigest: dig,
			Uptime: algebraic.FromStdDuration(3 * time.Minute), Idle: algebraic.FromStdDuration(15 * time.Second),
			Persist: option.DisabledControlPersist(),
		}},
		{"persist_yes", ports.MuxConnInfoSpec{
			MasterPID: 101, Endpoint: ep, HopCount: 1, HopDigest: dig,
			Uptime: algebraic.FromStdDuration(time.Hour), Idle: algebraic.FromStdDuration(time.Minute),
			Persist: option.IndefiniteControlPersist(),
		}},
		{"persist_timeout", ports.MuxConnInfoSpec{
			MasterPID: 102, Endpoint: ep, User: algebraic.Some(u), HopCount: 3, HopDigest: dig,
			Uptime: algebraic.FromStdDuration(4 * time.Minute), Idle: algebraic.FromStdDuration(2 * time.Minute),
			Persist: persist10m, PersistRemaining: algebraic.Some(algebraic.FromStdDuration(8 * time.Minute)),
		}},
	} {
		val, cErr := ports.NewMuxConnInfo(tc.spec)
		if cErr != nil {
			t.Fatalf("NewMuxConnInfo(%s): %v", tc.name, cErr)
		}
		assertJSONRoundTrip(t, "MuxConnInfo("+tc.name+")", val)
	}
}

func verifyActiveChannelSnapshotCodecs(t *testing.T) {
	t.Helper()
	fLocal, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.5:80")
	fDynUnix, _ := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, "/tmp/d.sock", ports.ForwardEndpointInvalid, "")
	fRevDyn, _ := ports.NewForwardSpec(ports.ForwardRemote, "0.0.0.0:1080", "")
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, ports.TUNUnitAny)
	fTUN, _ := ports.NewForwardTUNSpec(tunSpec)

	snapLocal, err := ports.NewActiveForwardSnapshotFromSpec(fLocal, "127.0.0.1:8080", 3)
	if err != nil || snapLocal.IsReverseDynamic() || snapLocal.ActiveConns() != 3 || snapLocal.BoundAddr() != "127.0.0.1:8080" {
		t.Fatalf("NewActiveForwardSnapshotFromSpec(local) 异常: (%+v, %v)", snapLocal, err)
	}
	assertJSONRoundTrip(t, "ActiveForwardSnapshot(local)", snapLocal,
		`{"direction":"bogus","bind_kind":"tcp","bind_addr":"127.0.0.1:8080","bound_addr":"127.0.0.1:8080"}`,
		`{"direction":"remote","bind_kind":"unix","bind_addr":"/run/r.sock","bound_addr":"/run/r.sock"}`,
		`{"direction":"local","bind_kind":"tcp","bind_addr":"127.0.0.1:8080","target_kind":"tcp","target_addr":"10.0.0.5:80","bound_addr":""}`,
		`{"direction":"tun","bind_kind":"tcp","bind_addr":"tun0","target_addr":"tunAny","bound_addr":"tun0"}`,
		`{"direction":"local","bind_kind":"tcp","bind_addr":"127.0.0.1:8080","target_kind":"tcp","target_addr":"10.0.0.5:80","bound_addr":"127.0.0.1:8080","extra":1}`,
	)
	snapDynUnix, err := ports.NewActiveForwardSnapshotFromSpec(fDynUnix, "/tmp/d.sock", 1)
	if err != nil || snapDynUnix.IsReverseDynamic() {
		t.Fatalf("NewActiveForwardSnapshotFromSpec(dynamic/unix) 异常: (%+v, %v)", snapDynUnix, err)
	}
	assertJSONRoundTrip(t, "ActiveForwardSnapshot(dynamic/unix)", snapDynUnix)

	snapRevDyn, err := ports.NewActiveForwardSnapshotFromSpec(fRevDyn, "0.0.0.0:1080", 5)
	if err != nil || !snapRevDyn.IsReverseDynamic() {
		t.Fatalf("NewActiveForwardSnapshotFromSpec(remote/rev-dyn) 异常: (%+v, %v)", snapRevDyn, err)
	}
	assertJSONRoundTrip(t, "ActiveForwardSnapshot(remote/rev-dyn)", snapRevDyn)

	snapTUN, err := ports.NewActiveForwardSnapshotFromSpec(fTUN, "tun0", 1)
	if err != nil || snapTUN.IsReverseDynamic() {
		t.Fatalf("NewActiveForwardSnapshotFromSpec(tun) 异常: (%+v, %v)", snapTUN, err)
	}
	assertJSONRoundTrip(t, "ActiveForwardSnapshot(tun)", snapTUN)

	var zeroSpec ports.ForwardSpec
	if _, err := ports.NewActiveForwardSnapshotFromSpec(zeroSpec, "127.0.0.1:1", 0); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ForwardSpec 须被 NewActiveForwardSnapshotFromSpec 拒绝，实际: %v", err)
	}

	emptySnap, err := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: 0, Forwards: []ports.ActiveForwardSnapshot{},
	})
	if err != nil || emptySnap.Forwards() != nil || emptySnap.ActiveForwardConns() != 0 {
		t.Fatalf("空 ActiveChannelSnapshot 须归一化 Forwards 为 nil: (%+v, %v)", emptySnap, err)
	}
	rawEmpty := assertJSONRoundTrip(t, "ActiveChannelSnapshot(empty)", emptySnap,
		`{"forwards":[]}`,
		`{"active_sessions":1,"forwards":[{}]}`,
		`{"active_sessions":1,"extra":1}`,
	)
	if strings.Contains(string(rawEmpty), "forwards") {
		t.Fatalf("空 Forwards 须经 omitzero 省略: %s", rawEmpty)
	}
	inFwds := []ports.ActiveForwardSnapshot{snapLocal, snapRevDyn}
	popSnap, err := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: 2, Forwards: inFwds,
	})
	if err != nil || popSnap.ActiveSessions() != 2 || popSnap.ActiveForwardConns() != 8 {
		t.Fatalf("ActiveChannelSnapshot(populated) 异常: (%+v, %v)", popSnap, err)
	}
	var zeroFwd ports.ActiveForwardSnapshot
	inFwds[0] = zeroFwd
	gotFwds := popSnap.Forwards()
	gotFwds[0] = zeroFwd
	if !popSnap.Forwards()[0].Equal(snapLocal) {
		t.Fatal("ActiveChannelSnapshot.Forwards 必须执行防御性拷贝")
	}
	assertJSONRoundTrip(t, "ActiveChannelSnapshot(populated)", popSnap)
}

func verifyMuxControlActionCompatCodecs(t *testing.T) {
	t.Helper()
	sock, _ := pathalg.ParseLocalSourcePath("/tmp/xops-compat.sock")
	fwd, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.5:80")
	for _, tc := range []struct {
		act  ports.MuxControlAction
		want string
	}{
		{ports.MuxActionConnInfo, "conninfo"},
		{ports.MuxActionChannels, "channels"},
	} {
		if !tc.act.IsValid() || tc.act.String() != tc.want {
			t.Fatalf("MuxControlAction(%s) 状态异常: valid=%v str=%q", tc.want, tc.act.IsValid(), tc.act.String())
		}
		raw, err := jsonv2.Marshal(tc.act, jsonv2.Deterministic(true))
		if err != nil || string(raw) != `"`+tc.want+`"` {
			t.Fatalf("MuxControlAction(%s) Marshal 异常: raw=%s err=%v", tc.want, raw, err)
		}
		var parsed ports.MuxControlAction
		if err := jsonv2.Unmarshal(raw, &parsed); err != nil || parsed != tc.act {
			t.Fatalf("MuxControlAction(%s) Unmarshal 异常: got=%v err=%v", tc.want, parsed, err)
		}
		req, err := ports.NewMuxControlRequest(tc.act, sock, algebraic.None[ports.ForwardSpec]())
		if err != nil || req.Action() != tc.act {
			t.Fatalf("NewMuxControlRequest(%s) 失败: (%+v, %v)", tc.want, req, err)
		}
		if _, err := ports.NewMuxControlRequest(tc.act, sock, algebraic.Some(fwd)); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("NewMuxControlRequest(%s, Some(fwd)) 必须拒绝: %v", tc.want, err)
		}
	}
}

type plainFormatImporterStub struct {
	format string
}

func (s plainFormatImporterStub) Format() string { return s.format }
func (s plainFormatImporterStub) Import(context.Context, string, io.Reader) (inventory.ImportBundle, error) {
	return inventory.NewImportBundle(inventory.ImportBundleSpec{SourceFormat: s.format})
}

type fileFormatImporterStub struct {
	plainFormatImporterStub
	calls    int
	lastPath pathalg.LocalSourcePath
	lastOpts ports.FileImportOptions
}

func (s *fileFormatImporterStub) ImportFile(_ context.Context, path pathalg.LocalSourcePath, opts ports.FileImportOptions) (inventory.ImportBundle, error) {
	s.calls++
	s.lastPath = path
	s.lastOpts = opts
	return inventory.NewImportBundle(inventory.ImportBundleSpec{SourceFormat: s.format})
}

type plainInteractionStub struct{ can bool }

func (p plainInteractionStub) CanInteract() bool { return p.can }
func (plainInteractionStub) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (plainInteractionStub) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}
func (plainInteractionStub) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrInteractionUnavailable
}
func (plainInteractionStub) PromptSecret(context.Context, ports.SecretPromptRequest, func(*secret.SecretBox) error) error {
	return ports.ErrInteractionUnavailable
}

type askpassInteractionStub struct {
	plainInteractionStub
	canSecret bool
}

func (a askpassInteractionStub) CanPromptSecret() bool { return a.canSecret }

type plainMuxStub struct{ ports.MuxSocketPort }

type inspectMuxStub struct {
	ports.MuxSocketPort
	info ports.MuxConnInfo
	ch   ports.ActiveChannelSnapshot
}

func (m inspectMuxStub) QueryConnInfo(context.Context, pathalg.LocalSourcePath) (ports.MuxConnInfo, error) {
	return m.info, nil
}
func (m inspectMuxStub) QueryChannels(context.Context, pathalg.LocalSourcePath) (ports.ActiveChannelSnapshot, error) {
	return m.ch, nil
}

type plainConnStub struct{ ports.TransportConn }

type inspectConnStub struct {
	ports.TransportConn
	ch ports.ActiveChannelSnapshot
}

func (c inspectConnStub) ActiveChannels(context.Context) (ports.ActiveChannelSnapshot, error) {
	return c.ch, nil
}

type plainRemoteSessStub struct{ ports.RemoteSession }

type directTTYRemoteSessStub struct {
	ports.RemoteSession
	direct bool
}

func (s directTTYRemoteSessStub) UsesDirectNativeTTY() bool { return s.direct }

// TestOpenSSHCompatHelpersAndGuards 验证渐进兼容与可选扩展路由辅助函数的零值/nil 守卫、降级回退与扩展委托。
func TestOpenSSHCompatHelpersAndGuards(t *testing.T) {
	verifyFileFormatImporterHelper(t)
	verifyCanPromptSecretHelper(t)
	verifyDirectNativeTTYHelper(t)
	verifyMuxAndConnQueryHelpers(t)
}

func verifyFileFormatImporterHelper(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var (
		nilCtx   context.Context
		zeroPath pathalg.LocalSourcePath
		zeroOpts ports.FileImportOptions
	)
	cfgPath, err := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	opts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
		FollowIncludes: true,
		SyncSourceKey:  "  /home/ops/.ssh/config  ",
	})
	if err != nil || !opts.IsValid() || !opts.FollowIncludes() || opts.SyncSourceKey() != "/home/ops/.ssh/config" {
		t.Fatalf("NewFileImportOptions 异常: (%+v, %v)", opts, err)
	}
	plain := plainFormatImporterStub{format: "csv"}
	if _, err := ports.ImportFromFile(nilCtx, plain, cfgPath, opts); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 须返回 ErrNilContext，实际: %v", err)
	}
	if _, err := ports.ImportFromFile(ctx, nil, cfgPath, opts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil imp 须返回 ErrInvalidArgument，实际: %v", err)
	}
	if _, err := ports.ImportFromFile(ctx, plain, zeroPath, opts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 path 须返回 ErrInvalidArgument，实际: %v", err)
	}
	if _, err := ports.ImportFromFile(ctx, plain, cfgPath, zeroOpts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 opts 须返回 ErrInvalidArgument，实际: %v", err)
	}
	if _, err := ports.ImportFromFile(ctx, plain, cfgPath, opts); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未实现 FileFormatImporter 的纯流导入器须返回 ErrUnsupported，实际: %v", err)
	}
	fileImp := &fileFormatImporterStub{plainFormatImporterStub: plainFormatImporterStub{format: "openssh"}}
	bundle, err := ports.ImportFromFile(ctx, fileImp, cfgPath, opts)
	if err != nil || !bundle.IsValid() || bundle.SourceFormat() != "openssh" || fileImp.calls != 1 || !fileImp.lastPath.Equal(cfgPath) || !fileImp.lastOpts.Equal(opts) {
		t.Fatalf("FileFormatImporter 委托异常: bundle=%+v calls=%d err=%v", bundle, fileImp.calls, err)
	}
}

func verifyCanPromptSecretHelper(t *testing.T) {
	t.Helper()
	if ports.CanPromptSecret(nil) {
		t.Fatal("CanPromptSecret(nil) 必须返回 false")
	}
	if !ports.CanPromptSecret(plainInteractionStub{can: true}) || ports.CanPromptSecret(plainInteractionStub{can: false}) {
		t.Fatal("未实现 SecretPromptCapable 时 CanPromptSecret 必须回退至 CanInteract()")
	}
	headlessAskpass := askpassInteractionStub{plainInteractionStub: plainInteractionStub{can: false}, canSecret: true}
	if headlessAskpass.CanInteract() || !ports.CanPromptSecret(headlessAskpass) {
		t.Fatal("实现 SecretPromptCapable 的无 TTY askpass 适配器须保持 CanInteract()==false 且 CanPromptSecret()==true")
	}
	ag, err := inventory.ParseAgentSpec("$SSH_AUTH_SOCK")
	if err != nil {
		t.Fatalf("ParseAgentSpec: %v", err)
	}
	streams := ports.ExecStreams{ForwardAgent: algebraic.Some(ag)}
	if gotAg, ok := streams.ForwardAgent.Get(); !ok || !gotAg.Equal(ag) {
		t.Fatalf("ExecStreams.ForwardAgent 字段异常: (%v, %v)", gotAg, ok)
	}
}

func verifyDirectNativeTTYHelper(t *testing.T) {
	t.Helper()
	if ports.UsesDirectNativeTTY(nil) {
		t.Fatal("UsesDirectNativeTTY(nil) 必须失败关闭返回 false")
	}
	if ports.UsesDirectNativeTTY(plainRemoteSessStub{}) {
		t.Fatal("未实现 DirectTTYRemoteSession 时 UsesDirectNativeTTY 必须返回 false")
	}
	if ports.UsesDirectNativeTTY(directTTYRemoteSessStub{direct: false}) {
		t.Fatal("DirectTTYRemoteSession 返回 false 时 UsesDirectNativeTTY 必须返回 false")
	}
	if !ports.UsesDirectNativeTTY(directTTYRemoteSessStub{direct: true}) {
		t.Fatal("DirectTTYRemoteSession 返回 true 时 UsesDirectNativeTTY 必须返回 true")
	}
	var zeroStreams ports.ExecStreams
	if !zeroStreams.EscapeChar.IsNone() {
		t.Fatal("零值 ExecStreams.EscapeChar 必须为 None")
	}
	defEsc := option.DefaultEscapeCharSpec()
	withDef := ports.ExecStreams{EscapeChar: algebraic.Some(defEsc)}
	if gotEsc, ok := withDef.EscapeChar.Get(); !ok || !gotEsc.Equal(defEsc) {
		t.Fatalf("ExecStreams.EscapeChar(default) 异常: (%v, %v)", gotEsc, ok)
	}
	disEsc := option.DisabledEscapeCharSpec()
	withDis := ports.ExecStreams{EscapeChar: algebraic.Some(disEsc)}
	if gotEsc, ok := withDis.EscapeChar.Get(); !ok || !gotEsc.Equal(disEsc) {
		t.Fatalf("ExecStreams.EscapeChar(disabled) 异常: (%v, %v)", gotEsc, ok)
	}
}

func verifyMuxAndConnQueryHelpers(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var nilCtx context.Context
	sock, _ := pathalg.ParseLocalSourcePath("/tmp/xops-q.sock")
	ep, _ := netaddr.ParseEndpoint("192.0.2.30:22")
	dig := plan.HopDigestFromSHA256(sha256.Sum256([]byte("query-helper")))
	info, _ := ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID: 77, Endpoint: ep, HopCount: 1, HopDigest: dig,
		Uptime: algebraic.FromStdDuration(time.Second), Idle: algebraic.FromStdDuration(0),
	})
	ch, _ := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{ActiveSessions: 1})

	if _, err := ports.QueryMuxConnInfo(nilCtx, plainMuxStub{}, sock); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("QueryMuxConnInfo(nil ctx) = %v", err)
	}
	if _, err := ports.QueryMuxConnInfo(ctx, nil, sock); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("QueryMuxConnInfo(nil mux) = %v", err)
	}
	if _, err := ports.QueryMuxConnInfo(ctx, plainMuxStub{}, sock); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("普通 MuxSocketPort QueryMuxConnInfo 须返回 ErrUnsupported，实际: %v", err)
	}
	if _, err := ports.QueryMuxChannels(ctx, plainMuxStub{}, sock); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("普通 MuxSocketPort QueryMuxChannels 须返回 ErrUnsupported，实际: %v", err)
	}
	if _, err := ports.QueryConnActiveChannels(nilCtx, plainConnStub{}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("QueryConnActiveChannels(nil ctx) = %v", err)
	}
	if _, err := ports.QueryConnActiveChannels(ctx, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("QueryConnActiveChannels(nil conn) = %v", err)
	}
	if _, err := ports.QueryConnActiveChannels(ctx, plainConnStub{}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("普通 TransportConn QueryConnActiveChannels 须返回 ErrUnsupported，实际: %v", err)
	}

	gotInfo, err := ports.QueryMuxConnInfo(ctx, inspectMuxStub{info: info, ch: ch}, sock)
	if err != nil || !gotInfo.Equal(info) {
		t.Fatalf("QueryMuxConnInfo 委托失败: (%+v, %v)", gotInfo, err)
	}
	gotCh, err := ports.QueryMuxChannels(ctx, inspectMuxStub{info: info, ch: ch}, sock)
	if err != nil || !gotCh.Equal(ch) {
		t.Fatalf("QueryMuxChannels 委托失败: (%+v, %v)", gotCh, err)
	}
	gotConnCh, err := ports.QueryConnActiveChannels(ctx, inspectConnStub{ch: ch})
	if err != nil || !gotConnCh.Equal(ch) {
		t.Fatalf("QueryConnActiveChannels 委托失败: (%+v, %v)", gotConnCh, err)
	}
}
