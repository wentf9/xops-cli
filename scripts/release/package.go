//go:build ignore

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type releaseTarget struct {
	id         string
	goos       string
	goarch     string
	cliArchive string
	migArchive string
	cliEntry   string
	migEntry   string
}

var allTargets = []releaseTarget{
	{id: "windows-amd64", goos: "windows", goarch: "amd64", cliArchive: "xops-windows-amd64.zip", migArchive: "xops-migrate-windows-amd64.zip", cliEntry: "xops.exe", migEntry: "xops-migrate.exe"},
	{id: "windows-arm64", goos: "windows", goarch: "arm64", cliArchive: "xops-windows-arm64.zip", migArchive: "xops-migrate-windows-arm64.zip", cliEntry: "xops.exe", migEntry: "xops-migrate.exe"},
	{id: "linux-amd64", goos: "linux", goarch: "amd64", cliArchive: "xops-linux-amd64.tar.gz", migArchive: "xops-migrate-linux-amd64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
	{id: "linux-arm64", goos: "linux", goarch: "arm64", cliArchive: "xops-linux-aarch64.tar.gz", migArchive: "xops-migrate-linux-aarch64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
	{id: "darwin-amd64", goos: "darwin", goarch: "amd64", cliArchive: "xops-darwin-amd64.tar.gz", migArchive: "xops-migrate-darwin-amd64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
	{id: "darwin-arm64", goos: "darwin", goarch: "arm64", cliArchive: "xops-darwin-arm64.tar.gz", migArchive: "xops-migrate-darwin-arm64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
	{id: "freebsd-amd64", goos: "freebsd", goarch: "amd64", cliArchive: "xops-freebsd-amd64.tar.gz", migArchive: "xops-migrate-freebsd-amd64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
	{id: "freebsd-arm64", goos: "freebsd", goarch: "arm64", cliArchive: "xops-freebsd-arm64.tar.gz", migArchive: "xops-migrate-freebsd-arm64.tar.gz", cliEntry: "xops", migEntry: "xops-migrate"},
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "[package] ERROR: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: package.go <build|checksums|self-test> [flags]")
	}
	switch args[0] {
	case "build":
		return runBuild(args[1:])
	case "checksums":
		return runChecksums(args[1:])
	case "self-test":
		return runSelfTest()
	default:
		return fmt.Errorf("unknown subcommand %q (expected build|checksums|self-test)", args[0])
	}
}

const (
	defaultGCFlags = ""
)

func buildLDFlags(version, commit, date string) string {
	return fmt.Sprintf("-s -w -funcalign=1 -X 'main.buildVersion=%s' -X 'main.buildCommit=%s' -X 'main.buildTime=%s'",
		version, commit, date)
}

func runBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	var targetID, distDir, version, commit, date, gcflags string
	var writeChecksums bool
	fs.StringVar(&targetID, "target", "all", "目标平台 ID（all 或 windows-amd64/linux-amd64/...）")
	fs.StringVar(&distDir, "dist", "dist", "发布归档输出目录")
	fs.StringVar(&version, "version", "unknown", "注入的 main.buildVersion")
	fs.StringVar(&commit, "commit", "unknown", "注入的 main.buildCommit")
	fs.StringVar(&date, "date", "unknown", "注入的 main.buildTime")
	fs.StringVar(&gcflags, "gcflags", defaultGCFlags, "传递给 go build 的 -gcflags")
	fs.BoolVar(&writeChecksums, "checksums", false, "构建完成后生成 checksums.txt（仅 target=all）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targets, err := selectTargets(targetID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return fmt.Errorf("create dist dir: %w", err)
	}
	ldflags := buildLDFlags(version, commit, date)
	for _, tgt := range targets {
		fmt.Printf("Compiling & packaging xops & xops-migrate for %s (%s)...\n", tgt.goos, tgt.goarch)
		if err := buildAndPackPair(tgt, distDir, gcflags, ldflags); err != nil {
			return err
		}
	}
	if writeChecksums {
		return generateChecksums(distDir, expectedArchiveNames())
	}
	return nil
}

func runChecksums(args []string) error {
	fs := flag.NewFlagSet("checksums", flag.ContinueOnError)
	var distDir string
	fs.StringVar(&distDir, "dist", "dist", "发布归档输出目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return generateChecksums(distDir, expectedArchiveNames())
}

func selectTargets(id string) ([]releaseTarget, error) {
	if id == "all" {
		return allTargets, nil
	}
	for _, t := range allTargets {
		if t.id == id {
			return []releaseTarget{t}, nil
		}
	}
	return nil, fmt.Errorf("unknown release target %q", id)
}

func expectedArchiveNames() []string {
	names := make([]string, 0, len(allTargets)*2)
	for _, t := range allTargets {
		names = append(names, t.cliArchive, t.migArchive)
	}
	slices.Sort(names)
	return names
}

func buildAndPackPair(tgt releaseTarget, distDir, gcflags, ldflags string) error {
	stageDir, err := os.MkdirTemp("", "xops-release-stage-*")
	if err != nil {
		return fmt.Errorf("create temp stage dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	pairs := []struct {
		pkg     string
		entry   string
		archive string
	}{
		{pkg: "./cmd/xops", entry: tgt.cliEntry, archive: tgt.cliArchive},
		{pkg: "./cmd/xops-migrate", entry: tgt.migEntry, archive: tgt.migArchive},
	}
	for _, item := range pairs {
		binPath := filepath.Join(stageDir, item.entry)
		if err := runGoBuild(tgt.goos, tgt.goarch, gcflags, ldflags, binPath, item.pkg); err != nil {
			return err
		}
		outPath := filepath.Join(distDir, item.archive)
		if err := packArchive(binPath, outPath, item.entry); err != nil {
			return fmt.Errorf("pack %s: %w", item.archive, err)
		}
	}
	return nil
}

func runGoBuild(goos, goarch, gcflags, ldflags, outBin, pkg string) error {
	args := []string{"build", "-trimpath"}
	if strings.TrimSpace(gcflags) != "" {
		args = append(args, "-gcflags", gcflags)
	}
	args = append(args, "-ldflags", ldflags, "-o", outBin, pkg)
	cmd := exec.Command("go", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = withEnv(os.Environ(), map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        goos,
		"GOARCH":      goarch,
	})
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go build %s (%s/%s): %w", pkg, goos, goarch, err)
	}
	return nil
}

func withEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func packArchive(srcPath, outPath, entryName string) error {
	if entryName == "" || strings.ContainsAny(entryName, `/\`) || entryName == "." || entryName == ".." {
		return fmt.Errorf("invalid archive entry name %q", entryName)
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), ".xops-pkg-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	switch {
	case strings.HasSuffix(outPath, ".tar.gz"):
		err = writeTarGz(tmp, srcPath, entryName)
	case strings.HasSuffix(outPath, ".zip"):
		err = writeZip(tmp, srcPath, entryName)
	default:
		err = fmt.Errorf("unsupported archive extension for %q", outPath)
	}
	if err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	success = true
	return nil
}

func writeTarGz(w io.Writer, srcPath, entryName string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	info, err := src.Stat()
	if err != nil {
		return err
	}

	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.Name = ""
	gz.Comment = ""

	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     entryName,
		Size:     info.Size(),
		Mode:     0o755,
		ModTime:  time.Unix(0, 0).UTC(),
		Format:   tar.FormatUSTAR,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := io.Copy(tw, src); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeZip(w io.Writer, srcPath, entryName string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	zw := zip.NewWriter(w)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})
	hdr := &zip.FileHeader{
		Name:     entryName,
		Method:   zip.Deflate,
		Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	hdr.SetMode(0o755)
	entry, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	if _, err := io.Copy(entry, src); err != nil {
		return err
	}
	return zw.Close()
}

func generateChecksums(distDir string, expected []string) error {
	entries, err := os.ReadDir(distDir)
	if err != nil {
		return fmt.Errorf("read dist dir: %w", err)
	}
	allowed := make(map[string]struct{}, len(expected)+1)
	for _, name := range expected {
		allowed[name] = struct{}{}
	}
	allowed["checksums.txt"] = struct{}{}
	for _, e := range entries {
		if strings.Contains(e.Name(), "xopsvet") {
			return fmt.Errorf("xopsvet artifact detected in %s: %s", distDir, e.Name())
		}
		if _, ok := allowed[e.Name()]; !ok {
			return fmt.Errorf("unexpected file detected in %s: %s", distDir, e.Name())
		}
	}

	var buf bytes.Buffer
	for _, name := range expected {
		p := filepath.Join(distDir, name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("missing or empty release artifact: %s", p)
		}
		sum, err := sha256File(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&buf, "%s  %s\n", sum, name)
	}
	outPath := filepath.Join(distDir, "checksums.txt")
	return os.WriteFile(outPath, buf.Bytes(), 0o644)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func runSelfTest() error {
	dir, err := os.MkdirTemp("", "xops-pkg-selftest-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	payload := bytes.Repeat([]byte("xops-deterministic-payload\n"), 256)
	src := filepath.Join(dir, "xops")
	if err := os.WriteFile(src, payload, 0o755); err != nil {
		return err
	}

	tgz1, tgz2 := filepath.Join(dir, "a1.tar.gz"), filepath.Join(dir, "a2.tar.gz")
	if err := packArchive(src, tgz1, "xops"); err != nil {
		return err
	}
	if err := packArchive(src, tgz2, "xops"); err != nil {
		return err
	}
	h1, _ := sha256File(tgz1)
	h2, _ := sha256File(tgz2)
	if h1 != h2 {
		return fmt.Errorf("tar.gz not deterministic: %s != %s", h1, h2)
	}
	if err := verifyTarGzPayload(tgz1, "xops", payload); err != nil {
		return err
	}

	z1, z2 := filepath.Join(dir, "b1.zip"), filepath.Join(dir, "b2.zip")
	if err := packArchive(src, z1, "xops.exe"); err != nil {
		return err
	}
	if err := packArchive(src, z2, "xops.exe"); err != nil {
		return err
	}
	zh1, _ := sha256File(z1)
	zh2, _ := sha256File(z2)
	if zh1 != zh2 {
		return fmt.Errorf("zip not deterministic: %s != %s", zh1, zh2)
	}
	if err := verifyZipPayload(z1, "xops.exe", payload); err != nil {
		return err
	}

	distDir := filepath.Join(dir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(distDir, "xopsvet"), []byte("bad"), 0o644); err != nil {
		return err
	}
	if err := generateChecksums(distDir, []string{"a1.tar.gz"}); err == nil {
		return errors.New("expected xopsvet hygiene check to fail")
	}
	_ = os.Remove(filepath.Join(distDir, "xopsvet"))
	if err := packArchive(src, filepath.Join(distDir, "a1.tar.gz"), "xops"); err != nil {
		return err
	}
	if err := generateChecksums(distDir, []string{"a1.tar.gz"}); err != nil {
		return err
	}
	cs, err := os.ReadFile(filepath.Join(distDir, "checksums.txt"))
	if err != nil {
		return err
	}
	want := h1 + "  a1.tar.gz\n"
	if string(cs) != want {
		return fmt.Errorf("checksums mismatch: got %q want %q", string(cs), want)
	}
	if err := verifyMakefileSync(); err != nil {
		return err
	}
	if err := verifyMakefileSyncSelfChecks(); err != nil {
		return err
	}
	fmt.Println("[package] self-test PASS")
	return nil
}

func verifyMakefileSync() error {
	makefilePath, err := locateRepoMakefile()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(makefilePath)
	if err != nil {
		return fmt.Errorf("read Makefile %s: %w", makefilePath, err)
	}
	return verifyMakefileSyncContent(string(raw))
}

func locateRepoMakefile() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("getwd: %w", err)
	}
	cur := wd
	for {
		mf := filepath.Join(cur, "Makefile")
		pkg := filepath.Join(cur, "scripts", "release", "package.go")
		if _, err := os.Stat(mf); err == nil {
			if _, err2 := os.Stat(pkg); err2 == nil {
				return mf, nil
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("Makefile not found from %s", wd)
		}
		cur = parent
	}
}

func verifyMakefileSyncContent(content string) error {
	vars := parseMakefileVars(content)
	binName := strings.TrimSpace(vars["BINARY_NAME"])
	migName := strings.TrimSpace(vars["MIGRATE_BINARY_NAME"])
	if binName == "" || migName == "" {
		return fmt.Errorf("Makefile missing BINARY_NAME (%q) or MIGRATE_BINARY_NAME (%q)", binName, migName)
	}
	rawArchives, ok := vars["RELEASE_ARCHIVES"]
	if !ok {
		return errors.New("Makefile missing RELEASE_ARCHIVES definition")
	}
	expanded := strings.NewReplacer(
		"$(BINARY_NAME)", binName,
		"$(MIGRATE_BINARY_NAME)", migName,
	).Replace(rawArchives)
	gotArchives := strings.Fields(expanded)
	slices.Sort(gotArchives)
	wantArchives := expectedArchiveNames()
	if !slices.Equal(gotArchives, wantArchives) {
		return fmt.Errorf("Makefile RELEASE_ARCHIVES drift:\n  got:  %v\n  want: %v", gotArchives, wantArchives)
	}
	gotGCFlags := normalizeWhitespace(vars["GCFLAGS"])
	if gotGCFlags != defaultGCFlags {
		return fmt.Errorf("Makefile GCFLAGS drift: got %q, want %q", gotGCFlags, defaultGCFlags)
	}
	gotLDFlags := normalizeWhitespace(vars["LDFLAGS"])
	wantLDFlags := buildLDFlags("$(VERSION)", "$(COMMIT)", "$(DATE)")
	if gotLDFlags != wantLDFlags {
		return fmt.Errorf("Makefile LDFLAGS drift:\n  got:  %q\n  want: %q", gotLDFlags, wantLDFlags)
	}
	return nil
}

func parseMakefileVars(content string) map[string]string {
	lines := joinMakefileContinuations(content)
	vars := make(map[string]string)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(line, "\t") {
			continue
		}
		name, val, ok := splitMakefileAssign(trimmed)
		if !ok {
			continue
		}
		if _, exists := vars[name]; !exists {
			vars[name] = strings.TrimSpace(val)
		}
	}
	return vars
}

func joinMakefileContinuations(content string) []string {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []string
	var buf strings.Builder
	continuing := false
	for _, line := range rawLines {
		if continuing {
			buf.WriteByte(' ')
		}
		if before, hasSlash := strings.CutSuffix(line, `\`); hasSlash {
			buf.WriteString(before)
			continuing = true
			continue
		}
		buf.WriteString(line)
		out = append(out, buf.String())
		buf.Reset()
		continuing = false
	}
	if continuing {
		out = append(out, buf.String())
	}
	return out
}

func splitMakefileAssign(line string) (name, val string, ok bool) {
	for _, op := range []string{":=", "?=", "="} {
		idx := strings.Index(line, op)
		if idx <= 0 {
			continue
		}
		lhs := strings.TrimSpace(line[:idx])
		if isMakeVarIdent(lhs) {
			return lhs, line[idx+len(op):], true
		}
	}
	return "", "", false
}

func isMakeVarIdent(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func verifyMakefileSyncSelfChecks() error {
	baseArchives := strings.Join(expectedArchiveNames(), " \\\n\t")
	valid := fmt.Sprintf("BINARY_NAME=xops\nMIGRATE_BINARY_NAME=xops-migrate\nRELEASE_ARCHIVES := \\\n\t%s\nGCFLAGS := %s\nLDFLAGS := %s\n",
		baseArchives, defaultGCFlags, buildLDFlags("$(VERSION)", "$(COMMIT)", "$(DATE)"))
	if err := verifyMakefileSyncContent(valid); err != nil {
		return fmt.Errorf("Makefile sync self-check failed on valid sample: %w", err)
	}
	driftCases := []struct {
		name string
		body string
	}{
		{"missing archive", strings.Replace(valid, "xops-linux-amd64.tar.gz", "", 1)},
		{"drifted gcflags", strings.Replace(valid, "GCFLAGS :=", "GCFLAGS := all=-N", 1)},
		{"drifted ldflags", strings.Replace(valid, "-funcalign=1", "", 1)},
	}
	for _, tc := range driftCases {
		if err := verifyMakefileSyncContent(tc.body); err == nil {
			return fmt.Errorf("Makefile sync self-check failed to reject %s", tc.name)
		}
	}
	return nil
}

func verifyTarGzPayload(path, wantName string, wantBody []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	hdr, err := tr.Next()
	if err != nil {
		return err
	}
	if hdr.Name != wantName || hdr.Mode != 0o755 {
		return fmt.Errorf("tar header mismatch: name=%q mode=%o", hdr.Name, hdr.Mode)
	}
	got, err := io.ReadAll(tr)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, wantBody) {
		return errors.New("tar payload mismatch")
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("expected single tar entry, got err=%v", err)
	}
	return nil
}

func verifyZipPayload(path, wantName string, wantBody []byte) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if len(zr.File) != 1 || zr.File[0].Name != wantName {
		return fmt.Errorf("zip entry mismatch: count=%d", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, wantBody) {
		return errors.New("zip payload mismatch")
	}
	return nil
}
