package apply_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time                             { return c.now }
func (c fixedClock) Since(t time.Time) time.Duration            { return c.now.Sub(t) }
func (c fixedClock) NewTimer(time.Duration) ports.Timer         { return nil }
func (c fixedClock) Sleep(context.Context, time.Duration) error { return nil }

type detEntropy struct {
	mu      sync.Mutex
	counter uint64
	seed    byte
}

func (e *detEntropy) Read(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range p {
		e.counter++
		p[i] = byte(e.counter) ^ e.seed ^ byte(i*17+3)
	}
	return len(p), nil
}

type dirEntrySnap struct {
	rel     string
	mode    fs.FileMode
	size    int64
	modTime int64
}

func snapshotTree(t *testing.T, root string) []dirEntrySnap {
	t.Helper()
	var out []dirEntrySnap
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		out = append(out, dirEntrySnap{
			rel:     rel,
			mode:    info.Mode(),
			size:    info.Size(),
			modTime: info.ModTime().UnixNano(),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree(%q): %v", root, err)
	}
	return out
}

func assertTreeUnchangedAndNoLocks(t *testing.T, root string, before []dirEntrySnap) {
	t.Helper()
	after := snapshotTree(t, root)
	if !slices.Equal(before, after) {
		t.Fatalf("旧目录存在写副作用:\nbefore=%+v\nafter=%+v", before, after)
	}
	for _, snap := range after {
		if strings.HasSuffix(snap.rel, ".lock") {
			t.Fatalf("旧目录绝不允许出现 .lock 文件: %q", snap.rel)
		}
	}
}

func mustLocalDir(t *testing.T, p string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(p)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", p, err)
	}
	return d
}

func mustLocalDest(t *testing.T, p string) pathalg.LocalRootedDest {
	t.Helper()
	d, err := pathalg.ParseLocalRootedDest(p)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q): %v", p, err)
	}
	return d
}

func mustWriteFile(t *testing.T, p string, data []byte, perm fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", p, err)
	}
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatalf("WriteFile(%q): %v", p, err)
	}
}

func staticPassphraseProvider(pass string, calls *atomic.Int32) apply.PassphraseProvider {
	return func(_ context.Context, _ string, use apply.PassphraseUseFunc) error {
		if calls != nil {
			calls.Add(1)
		}
		return secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error {
			return use(box)
		})
	}
}

func assertVaultSecretEquals(t *testing.T, v ports.SecretVault, storeName, itemName, want string) {
	t.Helper()
	ref, err := secret.NewRef(storeName, itemName)
	if err != nil {
		t.Fatalf("NewRef(%s/%s): %v", storeName, itemName, err)
	}
	matched := false
	err = v.WithSecret(context.Background(), ref, func(got *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(exp *secret.SecretBox) error {
			matched = got.Equal(exp)
			return nil
		})
	})
	if err != nil {
		t.Fatalf("WithSecret(%s/%s): %v", storeName, itemName, err)
	}
	if !matched {
		t.Fatalf("目标凭据 %s/%s 内容与旧凭据不一致", storeName, itemName)
	}
}

func assertBilingualError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("assertBilingualError 收到 nil error")
	}
	cat, loadErr := i18n.LoadCatalog()
	if loadErr != nil {
		t.Fatalf("LoadCatalog: %v", loadErr)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	if gotEn := enLoc.RenderError(err); gotEn != err.Error() {
		t.Fatalf("EN RenderError 不一致:\ngot =%q\nwant=%q", gotEn, err.Error())
	}
	if gotZh := zhLoc.RenderError(err); gotZh == "" || strings.ContainsAny(gotZh, "{}") {
		t.Fatalf("ZH RenderError 异常或残留占位符: %q", gotZh)
	}
}

func assertBilingualMessage(t *testing.T, msg domi18n.Message) {
	t.Helper()
	cat, loadErr := i18n.LoadCatalog()
	if loadErr != nil {
		t.Fatalf("LoadCatalog: %v", loadErr)
	}
	en := cat.For(domi18n.LocaleEn).Render(msg)
	zh := cat.For(domi18n.LocaleZh).Render(msg)
	if en == "" || strings.ContainsAny(en, "{}") {
		t.Fatalf("EN RenderMessage 异常或残留占位符: %q", en)
	}
	if zh == "" || strings.ContainsAny(zh, "{}") {
		t.Fatalf("ZH RenderMessage 异常或残留占位符: %q", zh)
	}
}

type memoryTargetVault struct {
	mu           sync.Mutex
	stored       map[string][]byte
	putCount     atomic.Int32
	withCount    atomic.Int32
	closeCount   atomic.Int32
	failPutAt    int32
	failPutErr   error
	dropOnDryRun map[string]bool
	verifyStub   func(ref secret.Ref, box *secret.SecretBox) error
}

func newMemoryTargetVault() *memoryTargetVault {
	return &memoryTargetVault{
		stored:       make(map[string][]byte),
		dropOnDryRun: make(map[string]bool),
	}
}

//xops:syncclosure
//xops:borrowed
func (m *memoryTargetVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	m.withCount.Add(1)
	m.mu.Lock()
	k := ref.Store() + "/" + ref.Item()
	dropped := m.dropOnDryRun[k]
	raw, ok := m.stored[k]
	m.mu.Unlock()
	if dropped || !ok {
		return ports.ErrSecretNotFound
	}
	return secret.WithBytes(slices.Clone(raw), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (m *memoryTargetVault) PutAndVerify(ctx context.Context, ref secret.Ref, box *secret.SecretBox) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if !ref.IsValid() || !box.IsValid() {
		return ports.ErrInvalidArgument
	}
	n := m.putCount.Add(1)
	if m.failPutAt > 0 && n == m.failPutAt {
		return m.failPutErr
	}
	if m.verifyStub != nil {
		if err := m.verifyStub(ref, box); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.stored[ref.Store()+"/"+ref.Item()] = []byte(fmt.Sprintf("len:%d", box.Len()))
	m.mu.Unlock()
	return nil
}

func (m *memoryTargetVault) Delete(_ context.Context, _ secret.Ref) error {
	return ports.ErrUnsupported
}

func (m *memoryTargetVault) Close() error {
	m.closeCount.Add(1)
	return nil
}

type stubLegacyKeychain struct {
	mu      sync.Mutex
	items   map[string]string
	errs    map[string]error
	reads   []string
	deleted bool
}

//xops:syncclosure
//xops:borrowed
func (s *stubLegacyKeychain) WithLegacySecret(_ context.Context, store, item string, fn func(box *secret.SecretBox) error) error {
	s.mu.Lock()
	k := store + "/" + item
	s.reads = append(s.reads, k)
	injectedErr := s.errs[k]
	val, ok := s.items[k]
	s.mu.Unlock()
	if injectedErr != nil {
		return injectedErr
	}
	if !ok {
		return ports.ErrSecretNotFound
	}
	return secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

type stubMacOSProber struct {
	statuses map[string]keychain.LegacySlotStatus
	calls    []string
}

func (p *stubMacOSProber) VerifyLegacySlot(_ context.Context, store, item string) (keychain.LegacySlotStatus, error) {
	k := store + "/" + item
	p.calls = append(p.calls, k)
	st, ok := p.statuses[k]
	if !ok {
		return keychain.LegacySlotStatusNotFound, nil
	}
	return st, nil
}

type stubProcessPort struct {
	handler func(spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error)
}

func (p *stubProcessPort) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	var zero ports.ProcessResult
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	var in []byte
	if stdin != nil {
		var err error
		in, err = io.ReadAll(stdin)
		if err != nil {
			return zero, err
		}
	}
	if p.handler == nil {
		return zero, errors.New("unexpected process invocation")
	}
	return p.handler(spec, in)
}

func (p *stubProcessPort) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return nil, ports.ErrUnsupported
}

func (p *stubProcessPort) DialStdio(_ context.Context, _ ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func mustProcessResult(t *testing.T, exitCode int, stdout, stderr []byte) ports.ProcessResult {
	t.Helper()
	res, err := ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(int32(exitCode)),
		Stdout:     bytes.Clone(stdout),
		Stderr:     bytes.Clone(stderr),
	})
	if err != nil {
		t.Fatalf("NewProcessResult: %v", err)
	}
	return res
}
