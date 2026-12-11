//go:build ignore

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	defaultRepo       = "wentf9/xops-cli"
	defaultPagesURL   = "https://wentf9.github.io/xops-packages"
	defaultAPKKey     = "xops-release"
	defaultMaintainer = "wuyue <wentf9@gmail.com>"
	projectSummary    = "Single-binary SSH/SFTP operations and guardrailed AI automation CLI"
	projectLicense    = "MIT"
)

var (
	semverRE = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	repoRE   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var coreArchiveNames = []string{
	"xops-darwin-amd64.tar.gz",
	"xops-darwin-arm64.tar.gz",
	"xops-freebsd-amd64.tar.gz",
	"xops-freebsd-arm64.tar.gz",
	"xops-linux-aarch64.tar.gz",
	"xops-linux-amd64.tar.gz",
	"xops-migrate-darwin-amd64.tar.gz",
	"xops-migrate-darwin-arm64.tar.gz",
	"xops-migrate-freebsd-amd64.tar.gz",
	"xops-migrate-freebsd-arm64.tar.gz",
	"xops-migrate-linux-aarch64.tar.gz",
	"xops-migrate-linux-amd64.tar.gz",
	"xops-migrate-windows-amd64.zip",
	"xops-migrate-windows-arm64.zip",
	"xops-windows-amd64.zip",
	"xops-windows-arm64.zip",
}

type parsedVersion struct {
	raw        string
	tag        string
	major      string
	minor      string
	patch      string
	prerelease string
	build      string
}

func (v parsedVersion) aurPkgVer() string {
	base := v.major + "." + v.minor + "." + v.patch
	if v.prerelease == "" {
		return base
	}
	// Arch vercmp 视 '_' 和 '.' 为新段（2.4.1_rc.1 > 2.4.1），须将首字母预发布标识直连 base（2.4.1rc1 < 2.4.1），后续段用 '.' 防碰撞，数字首段补 'pre' 前缀。
	segs := strings.FieldsFunc(v.prerelease, func(r rune) bool {
		return r == '.' || r == '-'
	})
	if len(segs) == 0 {
		return base
	}
	if segs[0][0] >= '0' && segs[0][0] <= '9' {
		return base + "pre" + strings.Join(segs, ".")
	}
	if len(segs) >= 2 && isASCIIAlpha(segs[0]) && segs[1][0] >= '0' && segs[1][0] <= '9' {
		head := segs[0] + segs[1]
		if len(segs) == 2 {
			return base + head
		}
		return base + head + "." + strings.Join(segs[2:], ".")
	}
	return base + strings.Join(segs, ".")
}

func (v parsedVersion) apkPkgVer() string {
	base := v.major + "." + v.minor + "." + v.patch
	if v.prerelease == "" {
		return base
	}
	// Alpine apk-tools 仅认无点号 _alphaN/_betaN/_preN/_rcN 为小于正式版的后缀；其余归入 _pre，多段数字追加 _pN 保序。
	tokens := splitAlphaNumTokens(strings.ToLower(v.prerelease))
	if len(tokens) == 0 {
		return base + "_pre0"
	}
	tag := "pre"
	rest := tokens
	switch tokens[0] {
	case "alpha", "beta", "pre", "rc":
		tag = tokens[0]
		rest = tokens[1:]
	}
	var nums []string
	for _, tok := range rest {
		if tok[0] >= '0' && tok[0] <= '9' {
			nums = append(nums, tok)
		}
	}
	if len(nums) == 0 {
		return base + "_" + tag + "0"
	}
	if len(nums) == 1 {
		return base + "_" + tag + nums[0]
	}
	return base + "_" + tag + nums[0] + "_p" + strings.Join(nums[1:], "_p")
}

func isASCIIAlpha(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func splitAlphaNumTokens(s string) []string {
	var tokens []string
	for i := 0; i < len(s); {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			start := i
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			tokens = append(tokens, s[start:i])
		case (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z'):
			start := i
			for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
				i++
			}
			tokens = append(tokens, s[start:i])
		default:
			i++
		}
	}
	return tokens
}

type renderConfig struct {
	version        parsedVersion
	repo           string
	pagesURL       string
	maintainer     string
	checksums      map[string]string
	licensePath    string
	licenseSHA256  string
	binRoot        string
	outDir         string
	rpmSignKey     string
	apkSignKey     string
	apkSignKeyName string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "[distgen] ERROR: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: distgen.go <render|merge-checksums|self-test> [flags]")
	}
	switch args[0] {
	case "render":
		return runRender(args[1:])
	case "merge-checksums":
		return runMergeChecksums(args[1:])
	case "self-test":
		return runSelfTest()
	default:
		return fmt.Errorf("unknown subcommand %q (expected render|merge-checksums|self-test)", args[0])
	}
}

func parseVersion(raw string) (parsedVersion, error) {
	s := strings.TrimSpace(raw)
	m := semverRE.FindStringSubmatch(s)
	if m == nil {
		return parsedVersion{}, fmt.Errorf("invalid SemVer version %q", raw)
	}
	noV := strings.TrimPrefix(s, "v")
	return parsedVersion{
		raw:        noV,
		tag:        "v" + noV,
		major:      m[1],
		minor:      m[2],
		patch:      m[3],
		prerelease: m[4],
		build:      m[5],
	}, nil
}

func validateRepo(repo string) (string, error) {
	r := strings.TrimSpace(repo)
	if !repoRE.MatchString(r) {
		return "", fmt.Errorf("invalid repository slug %q (expected owner/repo)", repo)
	}
	return r, nil
}

func normalizePagesURL(raw string) (string, error) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1") && !strings.HasPrefix(u, "http://localhost") {
		return "", fmt.Errorf("invalid pages URL %q (must start with https://)", raw)
	}
	return u, nil
}

func runRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	var verRaw, repo, pagesURL, maintainer, checksumsPath, outDir, target, binRoot, licensePath string
	var rpmSignKey, apkSignKey, apkSignKeyName string
	fs.StringVar(&verRaw, "version", "", "发布版本号（SemVer，如 v0.17.0 或 0.17.0）")
	fs.StringVar(&repo, "repo", defaultRepo, "GitHub 仓库（owner/repo）")
	fs.StringVar(&pagesURL, "pages-url", defaultPagesURL, "GitHub Pages Linux 仓库根 URL")
	fs.StringVar(&maintainer, "maintainer", defaultMaintainer, "包维护者信息（用于 AUR 与 nFPM，格式：Name <email>）")
	fs.StringVar(&checksumsPath, "checksums", "dist/checksums.txt", "核心归档 checksums.txt 路径")
	fs.StringVar(&outDir, "out", "dist-manifests", "渲染输出根目录")
	fs.StringVar(&target, "target", "all", "渲染目标: all|homebrew|scoop|aur|nfpm|linux-repo-meta")
	fs.StringVar(&binRoot, "bin-root", "dist-stage", "nFPM 打包读取 Linux 二进制的根目录（含 amd64/ 与 arm64/）")
	fs.StringVar(&licensePath, "license", "LICENSE", "LICENSE 文件路径（用于 AUR SHA-256 与 nFPM 打包）")
	fs.StringVar(&rpmSignKey, "rpm-sign-key", "", "可选 RPM GPG 私钥路径（非空时在 nFPM 配置中启用 rpm.signature）")
	fs.StringVar(&apkSignKey, "apk-sign-key", "", "可选 APK RSA 私钥路径（非空时在 nFPM 配置中启用 apk.signature）")
	fs.StringVar(&apkSignKeyName, "apk-sign-key-name", defaultAPKKey, "APK 签名密钥名称（对应 /etc/apk/keys/<name>.rsa.pub）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	ver, err := parseVersion(verRaw)
	if err != nil {
		return err
	}
	cleanRepo, err := validateRepo(repo)
	if err != nil {
		return err
	}
	cleanPages, err := normalizePagesURL(pagesURL)
	if err != nil {
		return err
	}
	cleanMaintainer := strings.TrimSpace(maintainer)
	if cleanMaintainer == "" {
		cleanMaintainer = defaultMaintainer
	}
	if strings.ContainsAny(cleanMaintainer, "\r\n") {
		return fmt.Errorf("invalid --maintainer value %q (must be a single line)", maintainer)
	}
	if strings.TrimSpace(outDir) == "" {
		return errors.New("--out must not be empty")
	}

	targets, err := parseRenderTargets(target)
	if err != nil {
		return err
	}

	needChecksums := slices.ContainsFunc(targets, func(t string) bool {
		return t == "homebrew" || t == "scoop" || t == "aur"
	})
	var sums map[string]string
	if needChecksums {
		sums, err = parseChecksumsFile(checksumsPath)
		if err != nil {
			return err
		}
	}

	var licenseSHA string
	if slices.Contains(targets, "aur") {
		licenseSHA, err = sha256File(licensePath)
		if err != nil {
			return fmt.Errorf("hash license file %s: %w", licensePath, err)
		}
	}

	cfg := renderConfig{
		version:        ver,
		repo:           cleanRepo,
		pagesURL:       cleanPages,
		maintainer:     cleanMaintainer,
		checksums:      sums,
		licensePath:    filepath.ToSlash(licensePath),
		licenseSHA256:  licenseSHA,
		binRoot:        filepath.ToSlash(binRoot),
		outDir:         outDir,
		rpmSignKey:     filepath.ToSlash(strings.TrimSpace(rpmSignKey)),
		apkSignKey:     filepath.ToSlash(strings.TrimSpace(apkSignKey)),
		apkSignKeyName: strings.TrimSpace(apkSignKeyName),
	}
	if cfg.apkSignKeyName == "" {
		cfg.apkSignKeyName = defaultAPKKey
	}

	return renderTargets(cfg, targets)
}

func parseRenderTargets(raw string) ([]string, error) {
	all := []string{"homebrew", "scoop", "aur", "nfpm", "linux-repo-meta"}
	t := strings.TrimSpace(strings.ToLower(raw))
	if t == "" || t == "all" {
		return all, nil
	}
	var out []string
	for part := range strings.SplitSeq(t, ",") {
		name := strings.TrimSpace(part)
		if name == "all" {
			return all, nil
		}
		if !slices.Contains(all, name) {
			return nil, fmt.Errorf("unknown render target %q (expected all|%s)", name, strings.Join(all, "|"))
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("render target must not be empty")
	}
	return out, nil
}

func renderTargets(cfg renderConfig, targets []string) error {
	for _, t := range targets {
		var err error
		switch t {
		case "homebrew":
			err = renderHomebrew(cfg)
		case "scoop":
			err = renderScoop(cfg)
		case "aur":
			err = renderAUR(cfg)
		case "nfpm":
			err = renderNFPM(cfg)
		case "linux-repo-meta":
			err = renderLinuxRepoMeta(cfg)
		default:
			err = fmt.Errorf("unsupported target %q", t)
		}
		if err != nil {
			return fmt.Errorf("render %s: %w", t, err)
		}
	}
	return nil
}

func parseChecksumsFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read checksums %s: %w", path, err)
	}
	sums := make(map[string]string, len(coreArchiveNames))
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 2 {
			return nil, fmt.Errorf("invalid checksums line %d in %s: %q", i+1, path, line)
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if !sha256RE.MatchString(hash) {
			return nil, fmt.Errorf("invalid SHA-256 on line %d in %s: %q", i+1, path, fields[0])
		}
		if strings.Contains(name, "xopsvet") {
			return nil, fmt.Errorf("forbidden xopsvet entry in %s: %s", path, name)
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("duplicate checksum entry for %s in %s", name, path)
		}
		sums[name] = hash
	}
	for _, want := range coreArchiveNames {
		if _, ok := sums[want]; !ok {
			return nil, fmt.Errorf("missing required archive checksum for %s in %s", want, path)
		}
	}
	return sums, nil
}

func (c renderConfig) downloadURL(asset string) string {
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", c.repo, c.version.tag, asset)
}

func (c renderConfig) mustHash(asset string) (string, error) {
	h, ok := c.checksums[asset]
	if !ok || !sha256RE.MatchString(h) {
		return "", fmt.Errorf("missing valid SHA-256 for %s", asset)
	}
	return h, nil
}

func renderHomebrew(cfg renderConfig) error {
	assets := []string{
		"xops-darwin-arm64.tar.gz",
		"xops-darwin-amd64.tar.gz",
		"xops-linux-aarch64.tar.gz",
		"xops-linux-amd64.tar.gz",
	}
	h := make(map[string]string, len(assets))
	for _, a := range assets {
		sum, err := cfg.mustHash(a)
		if err != nil {
			return err
		}
		h[a] = sum
	}

	var b strings.Builder
	fmt.Fprintf(&b, "class Xops < Formula\n")
	fmt.Fprintf(&b, "  desc %q\n", projectSummary)
	fmt.Fprintf(&b, "  homepage \"https://github.com/%s\"\n", cfg.repo)
	// Homebrew 可从 /releases/download/vX.Y.Z/ 自动推断稳定版；仅预发布或含 build 元数据时声明 version，避免 brew audit --strict 报错。
	if cfg.version.prerelease != "" || cfg.version.build != "" {
		fmt.Fprintf(&b, "  version %q\n", cfg.version.raw)
	}
	fmt.Fprintf(&b, "  license %q\n", projectLicense)
	b.WriteString("\n")
	b.WriteString("  on_macos do\n")
	writeHomebrewArchBlock(&b, "on_arm",
		cfg.downloadURL("xops-darwin-arm64.tar.gz"), h["xops-darwin-arm64.tar.gz"])
	b.WriteString("\n")
	writeHomebrewArchBlock(&b, "on_intel",
		cfg.downloadURL("xops-darwin-amd64.tar.gz"), h["xops-darwin-amd64.tar.gz"])
	b.WriteString("  end\n\n")
	b.WriteString("  on_linux do\n")
	writeHomebrewArchBlock(&b, "on_arm",
		cfg.downloadURL("xops-linux-aarch64.tar.gz"), h["xops-linux-aarch64.tar.gz"])
	b.WriteString("\n")
	writeHomebrewArchBlock(&b, "on_intel",
		cfg.downloadURL("xops-linux-amd64.tar.gz"), h["xops-linux-amd64.tar.gz"])
	b.WriteString("  end\n\n")
	b.WriteString("  def install\n")
	b.WriteString("    bin.install \"xops\"\n")
	b.WriteString("  end\n\n")
	b.WriteString("  test do\n")
	b.WriteString("    require \"json\"\n\n")
	b.WriteString("    xops_json = JSON.parse(shell_output(\"#{bin}/xops version --json\"))\n")
	b.WriteString("    assert_equal version.to_s, xops_json[\"version\"].to_s.delete_prefix(\"v\")\n")
	b.WriteString("  end\n")
	b.WriteString("end\n")

	return writeFileAtomic(filepath.Join(cfg.outDir, "homebrew", "Formula", "xops.rb"), []byte(b.String()), 0o644)
}

func writeHomebrewArchBlock(b *strings.Builder, block, xopsURL, xopsSHA string) {
	fmt.Fprintf(b, "    %s do\n", block)
	fmt.Fprintf(b, "      url %q\n", xopsURL)
	fmt.Fprintf(b, "      sha256 %q\n", xopsSHA)
	b.WriteString("    end\n")
}

type scoopArchEntry struct {
	URL  string `json:"url"`
	Hash string `json:"hash,omitzero"`
}

type scoopArchSet struct {
	AMD64 scoopArchEntry `json:"64bit"`
	ARM64 scoopArchEntry `json:"arm64"`
}

type scoopAutoupdateHash struct {
	URL string `json:"url"`
}

type scoopAutoupdate struct {
	Architecture scoopArchSet        `json:"architecture"`
	Hash         scoopAutoupdateHash `json:"hash"`
}

type scoopManifest struct {
	Version      string          `json:"version"`
	Description  string          `json:"description"`
	Homepage     string          `json:"homepage"`
	License      string          `json:"license"`
	Architecture scoopArchSet    `json:"architecture"`
	Bin          string          `json:"bin"`
	Checkver     string          `json:"checkver"`
	Autoupdate   scoopAutoupdate `json:"autoupdate"`
}

func renderScoop(cfg renderConfig) error {
	hXops64, err := cfg.mustHash("xops-windows-amd64.zip")
	if err != nil {
		return err
	}
	hXopsArm, err := cfg.mustHash("xops-windows-arm64.zip")
	if err != nil {
		return err
	}

	manifest := scoopManifest{
		Version:     cfg.version.raw,
		Description: projectSummary,
		Homepage:    "https://github.com/" + cfg.repo,
		License:     projectLicense,
		Architecture: scoopArchSet{
			AMD64: scoopArchEntry{
				URL:  cfg.downloadURL("xops-windows-amd64.zip"),
				Hash: hXops64,
			},
			ARM64: scoopArchEntry{
				URL:  cfg.downloadURL("xops-windows-arm64.zip"),
				Hash: hXopsArm,
			},
		},
		Bin:      "xops.exe",
		Checkver: "github",
		Autoupdate: scoopAutoupdate{
			Architecture: scoopArchSet{
				AMD64: scoopArchEntry{
					URL: fmt.Sprintf("https://github.com/%s/releases/download/v$version/xops-windows-amd64.zip", cfg.repo),
				},
				ARM64: scoopArchEntry{
					URL: fmt.Sprintf("https://github.com/%s/releases/download/v$version/xops-windows-arm64.zip", cfg.repo),
				},
			},
			Hash: scoopAutoupdateHash{
				URL: "$baseurl/checksums.txt",
			},
		},
	}

	raw, err := jsonv2.Marshal(manifest, jsonv2.Deterministic(true), jsontext.WithIndent("    "))
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic(filepath.Join(cfg.outDir, "scoop", "bucket", "xops.json"), raw, 0o644)
}

func renderAUR(cfg renderConfig) error {
	hXops64, err := cfg.mustHash("xops-linux-amd64.tar.gz")
	if err != nil {
		return err
	}
	hXopsArm, err := cfg.mustHash("xops-linux-aarch64.tar.gz")
	if err != nil {
		return err
	}
	if !sha256RE.MatchString(cfg.licenseSHA256) {
		return fmt.Errorf("missing valid LICENSE SHA-256")
	}

	pkgver := cfg.version.aurPkgVer()
	tagExpr := "v${pkgver}"
	extraTagLine := ""
	if "v"+pkgver != cfg.version.tag {
		tagExpr = "${_tag}"
		extraTagLine = fmt.Sprintf("_tag=%s\n", cfg.version.tag)
	}

	var pb strings.Builder
	fmt.Fprintf(&pb, "# Maintainer: %s\n", cfg.maintainer)
	pb.WriteString("pkgname=xops-bin\n")
	fmt.Fprintf(&pb, "pkgver=%s\n", pkgver)
	pb.WriteString(extraTagLine)
	pb.WriteString("pkgrel=1\n")
	fmt.Fprintf(&pb, "pkgdesc=%q\n", projectSummary)
	pb.WriteString("arch=('x86_64' 'aarch64')\n")
	fmt.Fprintf(&pb, "url=\"https://github.com/%s\"\n", cfg.repo)
	fmt.Fprintf(&pb, "license=('%s')\n", projectLicense)
	pb.WriteString("provides=('xops')\n")
	pb.WriteString("conflicts=('xops')\n")
	pb.WriteString("options=('!strip' '!debug')\n")
	fmt.Fprintf(&pb, "source=(\"xops-${pkgver}-LICENSE::https://raw.githubusercontent.com/%s/%s/LICENSE\")\n", cfg.repo, tagExpr)
	fmt.Fprintf(&pb, "sha256sums=('%s')\n", cfg.licenseSHA256)
	fmt.Fprintf(&pb, "source_x86_64=(\"xops-${pkgver}-amd64.tar.gz::https://github.com/%s/releases/download/%s/xops-linux-amd64.tar.gz\")\n", cfg.repo, tagExpr)
	fmt.Fprintf(&pb, "sha256sums_x86_64=('%s')\n", hXops64)
	fmt.Fprintf(&pb, "source_aarch64=(\"xops-${pkgver}-aarch64.tar.gz::https://github.com/%s/releases/download/%s/xops-linux-aarch64.tar.gz\")\n", cfg.repo, tagExpr)
	fmt.Fprintf(&pb, "sha256sums_aarch64=('%s')\n\n", hXopsArm)
	pb.WriteString("package() {\n")
	pb.WriteString("  install -Dm755 \"${srcdir}/xops\" \"${pkgdir}/usr/bin/xops\"\n")
	pb.WriteString("  install -Dm644 \"${srcdir}/xops-${pkgver}-LICENSE\" \"${pkgdir}/usr/share/licenses/${pkgname}/LICENSE\"\n")
	pb.WriteString("  install -dm755 \"${pkgdir}/usr/share/xops\"\n")
	pb.WriteString("  printf 'aur\\n' > \"${pkgdir}/usr/share/xops/install-channel\"\n")
	pb.WriteString("  chmod 0644 \"${pkgdir}/usr/share/xops/install-channel\"\n")
	pb.WriteString("}\n")

	if err := writeFileAtomic(filepath.Join(cfg.outDir, "aur", "PKGBUILD"), []byte(pb.String()), 0o644); err != nil {
		return err
	}

	var si strings.Builder
	si.WriteString("pkgbase = xops-bin\n")
	fmt.Fprintf(&si, "\tpkgdesc = %s\n", projectSummary)
	fmt.Fprintf(&si, "\tpkgver = %s\n", pkgver)
	si.WriteString("\tpkgrel = 1\n")
	fmt.Fprintf(&si, "\turl = https://github.com/%s\n", cfg.repo)
	si.WriteString("\tarch = x86_64\n")
	si.WriteString("\tarch = aarch64\n")
	fmt.Fprintf(&si, "\tlicense = %s\n", projectLicense)
	si.WriteString("\tprovides = xops\n")
	si.WriteString("\tconflicts = xops\n")
	si.WriteString("\toptions = !strip\n")
	si.WriteString("\toptions = !debug\n")
	fmt.Fprintf(&si, "\tsource = xops-%s-LICENSE::https://raw.githubusercontent.com/%s/%s/LICENSE\n", pkgver, cfg.repo, cfg.version.tag)
	fmt.Fprintf(&si, "\tsha256sums = %s\n", cfg.licenseSHA256)
	fmt.Fprintf(&si, "\tsource_x86_64 = xops-%s-amd64.tar.gz::%s\n", pkgver, cfg.downloadURL("xops-linux-amd64.tar.gz"))
	fmt.Fprintf(&si, "\tsha256sums_x86_64 = %s\n", hXops64)
	fmt.Fprintf(&si, "\tsource_aarch64 = xops-%s-aarch64.tar.gz::%s\n", pkgver, cfg.downloadURL("xops-linux-aarch64.tar.gz"))
	fmt.Fprintf(&si, "\tsha256sums_aarch64 = %s\n", hXopsArm)
	si.WriteString("\npkgname = xops-bin\n")

	return writeFileAtomic(filepath.Join(cfg.outDir, "aur", ".SRCINFO"), []byte(si.String()), 0o644)
}

func renderNFPM(cfg renderConfig) error {
	nfpmDir := filepath.Join(cfg.outDir, "nfpm")
	channelFiles := []struct {
		file    string
		content string
	}{
		{"install-channel-deb", "apt\n"},
		{"install-channel-rpm", "rpm\n"},
		{"install-channel-apk", "apk\n"},
	}
	for _, ch := range channelFiles {
		if err := writeFileAtomic(filepath.Join(nfpmDir, ch.file), []byte(ch.content), 0o644); err != nil {
			return err
		}
	}

	nfpmDirSlash := filepath.ToSlash(nfpmDir)
	for _, arch := range []string{"amd64", "arm64"} {
		// 省略顶层 release：deb 无修订后缀以适配 SemVer 修剪（rpm 默认 Release=1）；deb 用 copyright 满足 Debian Policy §12.5，rpm 用 type: license。
		var b strings.Builder
		writeNFPMHeader(&b, cfg, arch, cfg.version.raw, "semver", "", false)
		b.WriteString("contents:\n")
		writeNFPMBinContents(&b, cfg.binRoot, arch)
		fmt.Fprintf(&b, "  - src: %q\n", cfg.licensePath)
		b.WriteString("    dst: /usr/share/doc/xops/copyright\n")
		b.WriteString("    packager: deb\n")
		b.WriteString("    file_info:\n")
		b.WriteString("      mode: 0644\n")
		fmt.Fprintf(&b, "  - src: %q\n", cfg.licensePath)
		b.WriteString("    dst: /usr/share/licenses/xops/LICENSE\n")
		b.WriteString("    type: license\n")
		b.WriteString("    packager: rpm\n")
		b.WriteString("    file_info:\n")
		b.WriteString("      mode: 0644\n")
		for _, item := range []struct {
			file     string
			packager string
		}{
			{"install-channel-deb", "deb"},
			{"install-channel-rpm", "rpm"},
		} {
			fmt.Fprintf(&b, "  - src: %q\n", nfpmDirSlash+"/"+item.file)
			b.WriteString("    dst: /usr/share/xops/install-channel\n")
			fmt.Fprintf(&b, "    packager: %s\n", item.packager)
			b.WriteString("    file_info:\n")
			b.WriteString("      mode: 0644\n")
		}
		if cfg.rpmSignKey != "" {
			b.WriteString("rpm:\n")
			b.WriteString("  signature:\n")
			fmt.Fprintf(&b, "    key_file: %q\n", cfg.rpmSignKey)
		}

		outFile := filepath.Join(nfpmDir, fmt.Sprintf("nfpm-%s.yaml", arch))
		if err := writeFileAtomic(outFile, []byte(b.String()), 0o644); err != nil {
			return err
		}

		// nFPM v2.49.0 的 Overridables 不支持 release 且开启 KnownFields，且会过滤非 rpm/msi 的 type: license，故 apk 独立配置并用 version_schema: none + release: "0"。
		var apk strings.Builder
		writeNFPMHeader(&apk, cfg, arch, cfg.version.apkPkgVer(), "none", "0", true)
		apk.WriteString("contents:\n")
		writeNFPMBinContents(&apk, cfg.binRoot, arch)
		fmt.Fprintf(&apk, "  - src: %q\n", cfg.licensePath)
		apk.WriteString("    dst: /usr/share/licenses/xops/LICENSE\n")
		apk.WriteString("    file_info:\n")
		apk.WriteString("      mode: 0644\n")
		fmt.Fprintf(&apk, "  - src: %q\n", nfpmDirSlash+"/install-channel-apk")
		apk.WriteString("    dst: /usr/share/xops/install-channel\n")
		apk.WriteString("    file_info:\n")
		apk.WriteString("      mode: 0644\n")
		if cfg.apkSignKey != "" {
			apk.WriteString("apk:\n")
			apk.WriteString("  signature:\n")
			fmt.Fprintf(&apk, "    key_file: %q\n", cfg.apkSignKey)
			fmt.Fprintf(&apk, "    key_name: %q\n", cfg.apkSignKeyName)
		}

		apkOutFile := filepath.Join(nfpmDir, fmt.Sprintf("nfpm-apk-%s.yaml", arch))
		if err := writeFileAtomic(apkOutFile, []byte(apk.String()), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func writeNFPMHeader(b *strings.Builder, cfg renderConfig, arch, version, versionSchema, release string, singleLineDesc bool) {
	b.WriteString("name: xops\n")
	fmt.Fprintf(b, "arch: %s\n", arch)
	b.WriteString("platform: linux\n")
	fmt.Fprintf(b, "version: %q\n", version)
	fmt.Fprintf(b, "version_schema: %s\n", versionSchema)
	if release != "" {
		fmt.Fprintf(b, "release: %q\n", release)
	}
	b.WriteString("section: utils\n")
	b.WriteString("priority: optional\n")
	fmt.Fprintf(b, "maintainer: %q\n", cfg.maintainer)
	if singleLineDesc {
		fmt.Fprintf(b, "description: %q\n", projectSummary)
	} else {
		b.WriteString("description: |-\n")
		fmt.Fprintf(b, "  %s\n", projectSummary)
		b.WriteString("  Provides the xops command-line tool for SSH/SFTP host operations and guardrailed AI automation.\n")
	}
	b.WriteString("vendor: XOps\n")
	fmt.Fprintf(b, "homepage: https://github.com/%s\n", cfg.repo)
	fmt.Fprintf(b, "license: %s\n", projectLicense)
}

func writeNFPMBinContents(b *strings.Builder, binRoot, arch string) {
	fmt.Fprintf(b, "  - src: %q\n", binRoot+"/"+arch+"/xops")
	b.WriteString("    dst: /usr/bin/xops\n")
	b.WriteString("    file_info:\n")
	b.WriteString("      mode: 0755\n")
}

func renderLinuxRepoMeta(cfg renderConfig) error {
	metaDir := filepath.Join(cfg.outDir, "linux-repo-meta")
	rpmRepo := fmt.Sprintf(`[xops]
name=XOps CLI Official RPM Repository
baseurl=%s/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=%s/gpg.key
`, cfg.pagesURL, cfg.pagesURL)
	if err := writeFileAtomic(filepath.Join(metaDir, "rpm", "xops.repo"), []byte(rpmRepo), 0o644); err != nil {
		return err
	}

	indexHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>XOps CLI Official Linux Package Repositories</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
    body { max-width: 860px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.6; }
    h1, h2 { line-height: 1.3; }
    pre { padding: 1rem; border-radius: 8px; overflow-x: auto; background: rgba(127, 127, 127, 0.14); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.92em; }
    .meta { opacity: 0.85; margin-bottom: 1.5rem; }
  </style>
</head>
<body>
  <h1>XOps CLI Official Linux Package Repositories</h1>
  <p class="meta">
    Latest release: <strong><a href="https://github.com/%[1]s/releases/tag/%[2]s">%[2]s</a></strong>
    &middot;
    <a href="https://github.com/%[1]s">GitHub</a>
    &middot;
    <a href="%[3]s/gpg.key">GPG Public Key</a>
    &middot;
    <a href="%[3]s/xops-release.rsa.pub">Alpine RSA Public Key</a>
  </p>
  <p>Each package installs <code>xops</code> into <code>/usr/bin</code>.</p>

  <h2>Debian / Ubuntu (APT &mdash; amd64, arm64)</h2>
  <pre><code>sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL %[3]s/gpg.key | sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] %[3]s/apt stable main" | sudo tee /etc/apt/sources.list.d/xops.list &gt;/dev/null
sudo apt-get update &amp;&amp; sudo apt-get install -y xops</code></pre>

  <h2>Fedora / RHEL / Rocky / AlmaLinux (DNF/YUM &mdash; x86_64, aarch64)</h2>
  <pre><code>sudo curl -fsSL %[3]s/rpm/xops.repo -o /etc/yum.repos.d/xops.repo
sudo dnf install -y xops</code></pre>

  <h2>Alpine Linux (APK &mdash; x86_64, aarch64)</h2>
  <pre><code># Run as root (or prefix with doas/sudo if installed)
wget -qO /etc/apk/keys/xops-release.rsa.pub %[3]s/xops-release.rsa.pub
grep -qxF '%[3]s/apk' /etc/apk/repositories || echo '%[3]s/apk' &gt;&gt; /etc/apk/repositories
apk update &amp;&amp; apk add xops</code></pre>
</body>
</html>
`, cfg.repo, cfg.version.tag, cfg.pagesURL)

	return writeFileAtomic(filepath.Join(metaDir, "index.html"), []byte(indexHTML), 0o644)
}

func runMergeChecksums(args []string) error {
	fs := flag.NewFlagSet("merge-checksums", flag.ContinueOnError)
	var distDir, pkgDir, outPath string
	fs.StringVar(&distDir, "dist", "dist", "包含 16 个核心归档的目录")
	fs.StringVar(&pkgDir, "pkg-dir", "dist-pkg", "包含 6 个 Linux 原生包（.deb/.rpm/.apk）的目录")
	fs.StringVar(&outPath, "out", "dist-pkg/checksums.txt", "合并后的统一 checksums.txt 输出路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	return mergeChecksums(distDir, pkgDir, outPath)
}

func mergeChecksums(distDir, pkgDir, outPath string) error {
	coreAllowed := make(map[string]struct{}, len(coreArchiveNames)+1)
	for _, name := range coreArchiveNames {
		coreAllowed[name] = struct{}{}
	}
	coreAllowed["checksums.txt"] = struct{}{}

	distEntries, err := os.ReadDir(distDir)
	if err != nil {
		return fmt.Errorf("read dist dir %s: %w", distDir, err)
	}
	for _, e := range distEntries {
		name := e.Name()
		if strings.Contains(name, "xopsvet") {
			return fmt.Errorf("xopsvet artifact detected in %s: %s", distDir, name)
		}
		if _, ok := coreAllowed[name]; !ok {
			return fmt.Errorf("unexpected file detected in %s: %s", distDir, name)
		}
	}

	var existingCoreSums map[string]string
	coreCSPath := filepath.Join(distDir, "checksums.txt")
	if _, err := os.Stat(coreCSPath); err == nil {
		existingCoreSums, err = parseChecksumsFile(coreCSPath)
		if err != nil {
			return fmt.Errorf("validate existing %s: %w", coreCSPath, err)
		}
	}

	allFiles := make(map[string]string, len(coreArchiveNames)+6)
	for _, name := range coreArchiveNames {
		p := filepath.Join(distDir, name)
		if err := ensureRegularNonEmpty(p); err != nil {
			return err
		}
		sum, err := sha256File(p)
		if err != nil {
			return err
		}
		if existingCoreSums != nil && existingCoreSums[name] != sum {
			return fmt.Errorf("checksum mismatch for %s against %s: got %s, file has %s", name, coreCSPath, sum, existingCoreSums[name])
		}
		allFiles[name] = sum
	}

	pkgEntries, err := os.ReadDir(pkgDir)
	if err != nil {
		return fmt.Errorf("read pkg dir %s: %w", pkgDir, err)
	}
	var (
		debAMD64, debARM64   int
		rpmX8664, rpmAARCH64 int
		apkX8664, apkAARCH64 int
	)
	outAbs, _ := filepath.Abs(outPath)
	for _, e := range pkgEntries {
		name := e.Name()
		if strings.Contains(name, "xopsvet") {
			return fmt.Errorf("xopsvet artifact detected in %s: %s", pkgDir, name)
		}
		if strings.Contains(name, "~") {
			return fmt.Errorf("package filename contains '~' which GitHub Releases rewrites to '.'; normalize '~' to '.' before merge-checksums: %s", name)
		}
		p := filepath.Join(pkgDir, name)
		pAbs, _ := filepath.Abs(p)
		if name == "checksums.txt" || (outAbs != "" && pAbs == outAbs) {
			continue
		}
		if err := ensureRegularNonEmpty(p); err != nil {
			return err
		}
		switch {
		case strings.HasSuffix(name, ".deb"):
			switch {
			case strings.Contains(name, "_amd64.deb"):
				debAMD64++
			case strings.Contains(name, "_arm64.deb"):
				debARM64++
			default:
				return fmt.Errorf("unexpected .deb architecture filename in %s: %s", pkgDir, name)
			}
		case strings.HasSuffix(name, ".rpm"):
			switch {
			case strings.Contains(name, ".x86_64.rpm"):
				rpmX8664++
			case strings.Contains(name, ".aarch64.rpm"):
				rpmAARCH64++
			default:
				return fmt.Errorf("unexpected .rpm architecture filename in %s: %s", pkgDir, name)
			}
		case strings.HasSuffix(name, ".apk"):
			switch {
			case strings.Contains(name, "_x86_64.apk") || strings.Contains(name, "-x86_64.apk"):
				apkX8664++
			case strings.Contains(name, "_aarch64.apk") || strings.Contains(name, "-aarch64.apk"):
				apkAARCH64++
			default:
				return fmt.Errorf("unexpected .apk architecture filename in %s: %s", pkgDir, name)
			}
		default:
			return fmt.Errorf("unsupported package suffix in %s: %s", pkgDir, name)
		}
		if _, dup := allFiles[name]; dup {
			return fmt.Errorf("duplicate filename across dist and pkg-dir: %s", name)
		}
		sum, err := sha256File(p)
		if err != nil {
			return err
		}
		allFiles[name] = sum
	}

	if debAMD64 != 1 || debARM64 != 1 || rpmX8664 != 1 || rpmAARCH64 != 1 || apkX8664 != 1 || apkAARCH64 != 1 {
		return fmt.Errorf("incomplete or duplicate Linux package set in %s (deb amd64=%d arm64=%d, rpm x86_64=%d aarch64=%d, apk x86_64=%d aarch64=%d; expected 1 each)",
			pkgDir, debAMD64, debARM64, rpmX8664, rpmAARCH64, apkX8664, apkAARCH64)
	}
	if len(allFiles) != 22 {
		return fmt.Errorf("expected 22 merged artifacts, got %d", len(allFiles))
	}

	names := make([]string, 0, len(allFiles))
	for name := range allFiles {
		names = append(names, name)
	}
	slices.Sort(names)

	var buf bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&buf, "%s  %s\n", allFiles[name], name)
	}
	return writeFileAtomic(outPath, buf.Bytes(), 0o644)
}

func ensureRegularNonEmpty(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("missing release artifact %s: %w", path, err)
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return fmt.Errorf("release artifact is not a non-empty regular file: %s", path)
	}
	return nil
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

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".distgen-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func runSelfTest() error {
	if err := verifyVersionParserSelfTest(); err != nil {
		return err
	}
	if err := verifyCoreArchiveSyncWithPackageGo(); err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "xops-distgen-selftest-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	sums := syntheticChecksums()
	csPath := filepath.Join(tmpDir, "checksums.txt")
	if err := writeSyntheticChecksumsFile(csPath, sums); err != nil {
		return err
	}
	licPath := filepath.Join(tmpDir, "LICENSE")
	if err := os.WriteFile(licPath, []byte("MIT License\n\nCopyright (c) 2026 wuyue\n"), 0o644); err != nil {
		return err
	}
	licSHA, err := sha256File(licPath)
	if err != nil {
		return err
	}

	out1 := filepath.Join(tmpDir, "out")
	commonArgs := []string{
		"--version=v2.4.1",
		"--repo=wentf9/xops-cli",
		"--checksums=" + csPath,
		"--license=" + licPath,
		"--bin-root=dist-stage",
		"--target=all",
		"--out=" + out1,
	}
	if err := runRender(commonArgs); err != nil {
		return fmt.Errorf("render stable #1: %w", err)
	}
	snap1, err := snapshotTree(out1)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(out1); err != nil {
		return err
	}
	if err := runRender(commonArgs); err != nil {
		return fmt.Errorf("render stable #2: %w", err)
	}
	snap2, err := snapshotTree(out1)
	if err != nil {
		return err
	}
	if err := verifySnapshotsIdentical(snap1, snap2); err != nil {
		return fmt.Errorf("determinism check failed: %w", err)
	}
	if err := verifyNoUnexpandedPlaceholders(out1); err != nil {
		return err
	}
	if err := verifyNoMigrateInRenderedTree(out1); err != nil {
		return err
	}
	if err := verifyHomebrewOutput(filepath.Join(out1, "homebrew", "Formula", "xops.rb"), "2.4.1", false, sums); err != nil {
		return err
	}
	if err := verifyScoopOutput(filepath.Join(out1, "scoop", "bucket", "xops.json"), "2.4.1", sums); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(out1, "chocolatey")); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unexpected chocolatey output directory in %s", out1)
	}
	if err := verifyAUROutput(filepath.Join(out1, "aur"), "2.4.1", "v2.4.1", sums, licSHA); err != nil {
		return err
	}
	if err := verifyNFPMOutput(filepath.Join(out1, "nfpm"), "2.4.1", "2.4.1", false); err != nil {
		return err
	}
	if err := verifyLinuxRepoMetaOutput(filepath.Join(out1, "linux-repo-meta"), "v2.4.1"); err != nil {
		return err
	}

	outSigned := filepath.Join(tmpDir, "out-signed")
	if err := runRender([]string{
		"--version=v2.4.1",
		"--target=nfpm",
		"--out=" + outSigned,
		"--license=" + licPath,
		"--bin-root=dist-stage",
		"--rpm-sign-key=/tmp/test-rpm.gpg",
		"--apk-sign-key=/tmp/xops-release.rsa",
		"--apk-sign-key-name=xops-release",
	}); err != nil {
		return fmt.Errorf("render signed nfpm: %w", err)
	}
	if err := verifyNoUnexpandedPlaceholders(outSigned); err != nil {
		return err
	}
	if err := verifyNoMigrateInRenderedTree(outSigned); err != nil {
		return err
	}
	if err := verifyNFPMOutput(filepath.Join(outSigned, "nfpm"), "2.4.1", "2.4.1", true); err != nil {
		return err
	}

	outPre := filepath.Join(tmpDir, "out-pre")
	if err := runRender([]string{
		"--version=v2.4.1-rc.1",
		"--checksums=" + csPath,
		"--license=" + licPath,
		"--out=" + outPre,
		"--target=all",
	}); err != nil {
		return fmt.Errorf("render prerelease: %w", err)
	}
	if err := verifyNoUnexpandedPlaceholders(outPre); err != nil {
		return err
	}
	if err := verifyNoMigrateInRenderedTree(outPre); err != nil {
		return err
	}
	if err := verifyHomebrewOutput(filepath.Join(outPre, "homebrew", "Formula", "xops.rb"), "2.4.1-rc.1", true, sums); err != nil {
		return err
	}
	if err := verifyAUROutput(filepath.Join(outPre, "aur"), "2.4.1rc1", "v2.4.1-rc.1", sums, licSHA); err != nil {
		return err
	}
	if err := verifyNFPMOutput(filepath.Join(outPre, "nfpm"), "2.4.1-rc.1", "2.4.1_rc1", false); err != nil {
		return err
	}

	if _, err := parseRenderTargets("chocolatey"); err == nil {
		return errors.New("expected removed chocolatey target to fail")
	}

	badCS := filepath.Join(tmpDir, "bad-checksums.txt")
	if err := os.WriteFile(badCS, []byte(sums["xops-linux-amd64.tar.gz"]+"  xops-linux-amd64.tar.gz\n"), 0o644); err != nil {
		return err
	}
	if err := runRender([]string{"--version=v2.4.1", "--checksums=" + badCS, "--out=" + filepath.Join(tmpDir, "bad-out"), "--target=homebrew"}); err == nil {
		return errors.New("expected render with incomplete checksums.txt to fail")
	}

	if err := verifyMergeChecksumsSelfTest(tmpDir); err != nil {
		return err
	}

	fmt.Println("[distgen] self-test PASS")
	return nil
}

func verifyVersionParserSelfTest() error {
	for _, good := range []string{"v2.0.0", "2.0.0", "v0.16.0", "v2.1.0-rc.1", "2.1.0-beta.2+build.9"} {
		if _, err := parseVersion(good); err != nil {
			return fmt.Errorf("expected valid SemVer %q, got %w", good, err)
		}
	}
	for _, bad := range []string{"", "2.0", "v01.2.3", "dev", "v2.0.0;rm -rf /", "v2.0.0\ninjection"} {
		if _, err := parseVersion(bad); err == nil {
			return fmt.Errorf("expected invalid SemVer %q to fail", bad)
		}
	}

	aurCases := []struct {
		raw  string
		want string
	}{
		{"v2.4.1", "2.4.1"},
		{"v2.4.1-alpha.1", "2.4.1alpha1"},
		{"v2.4.1-beta.2", "2.4.1beta2"},
		{"v2.4.1-rc.1", "2.4.1rc1"},
		{"v2.4.1-rc.1.2", "2.4.1rc1.2"},
		{"v2.4.1-rc.2", "2.4.1rc2"},
		{"v2.4.1-rc.10", "2.4.1rc10"},
		{"v2.4.1-rc.12", "2.4.1rc12"},
		{"v2.4.1-1", "2.4.1pre1"},
		{"v2.4.1-1.2", "2.4.1pre1.2"},
		{"v2.4.1-12", "2.4.1pre12"},
		{"v2.4.1-rc.1-beta.2", "2.4.1rc1.beta.2"},
	}
	for _, tc := range aurCases {
		pv, err := parseVersion(tc.raw)
		if err != nil {
			return fmt.Errorf("parseVersion(%q): %w", tc.raw, err)
		}
		got := pv.aurPkgVer()
		if got != tc.want {
			return fmt.Errorf("aurPkgVer(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if strings.ContainsAny(got, "-:/ \t\r\n") {
			return fmt.Errorf("aurPkgVer(%q) = %q contains forbidden PKGBUILD pkgver characters", tc.raw, got)
		}
	}
	ordered := []string{
		"2.4.1alpha1",
		"2.4.1beta2",
		"2.4.1pre1",
		"2.4.1pre1.2",
		"2.4.1pre12",
		"2.4.1rc1",
		"2.4.1rc1.2",
		"2.4.1rc2",
		"2.4.1rc10",
		"2.4.1rc12",
		"2.4.1",
	}
	for i := 0; i < len(ordered)-1; i++ {
		if cmp := alpmVercmp(ordered[i], ordered[i+1]); cmp >= 0 {
			return fmt.Errorf("expected alpmVercmp(%q, %q) < 0, got %d", ordered[i], ordered[i+1], cmp)
		}
		if cmp := alpmVercmp(ordered[i+1], ordered[i]); cmp <= 0 {
			return fmt.Errorf("expected alpmVercmp(%q, %q) > 0, got %d", ordered[i+1], ordered[i], cmp)
		}
	}
	if cmp := alpmVercmp("2.4.1_rc.1", "2.4.1"); cmp <= 0 {
		return fmt.Errorf("expected regression check alpmVercmp(2.4.1_rc.1, 2.4.1) > 0, got %d", cmp)
	}

	apkVerRE := regexp.MustCompile(`^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:_(?:alpha|beta|pre|rc)[0-9]+(?:_p[0-9]+)*)?$`)
	apkCases := []struct {
		raw  string
		want string
	}{
		{"v2.4.1", "2.4.1"},
		{"v2.4.1-alpha.1", "2.4.1_alpha1"},
		{"v2.4.1-beta.2", "2.4.1_beta2"},
		{"v2.4.1-pre.1", "2.4.1_pre1"},
		{"v2.4.1-rc.1", "2.4.1_rc1"},
		{"v2.4.1-rc.2", "2.4.1_rc2"},
		{"v2.4.1-rc.10", "2.4.1_rc10"},
		{"v2.4.1-rc.1.2", "2.4.1_rc1_p2"},
		{"v2.4.1-canary.3", "2.4.1_pre3"},
		{"v2.4.1-canary", "2.4.1_pre0"},
		{"v2.4.1-1", "2.4.1_pre1"},
		{"v2.4.1-RC.2", "2.4.1_rc2"},
	}
	for _, tc := range apkCases {
		pv, err := parseVersion(tc.raw)
		if err != nil {
			return fmt.Errorf("parseVersion(%q): %w", tc.raw, err)
		}
		got := pv.apkPkgVer()
		if got != tc.want {
			return fmt.Errorf("apkPkgVer(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if !apkVerRE.MatchString(got) {
			return fmt.Errorf("apkPkgVer(%q) = %q violates Alpine apk version grammar", tc.raw, got)
		}
	}
	return nil
}

func alpmVercmp(a, b string) int {
	if a == b {
		return 0
	}
	isAlnum := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isAlpha := func(c byte) bool { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }

	i, j := 0, 0
	for i < len(a) && j < len(b) {
		p1, p2 := i, j
		for i < len(a) && !isAlnum(a[i]) {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) {
			j++
		}
		// libalpm 规则：分隔符数量不等时，跳过更多分隔符的一侧版本更低。
		if i-p1 != j-p2 {
			if i-p1 < j-p2 {
				return -1
			}
			return 1
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		s1, s2 := i, j
		isNum := false
		if isDigit(a[i]) {
			isNum = true
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		// libalpm 规则：数字段严格大于字母段。
		if s2 == j {
			if isNum {
				return 1
			}
			return -1
		}
		seg1, seg2 := a[s1:i], b[s2:j]
		if isNum {
			seg1 = strings.TrimLeft(seg1, "0")
			seg2 = strings.TrimLeft(seg2, "0")
			if len(seg1) != len(seg2) {
				if len(seg1) > len(seg2) {
					return 1
				}
				return -1
			}
		}
		if seg1 != seg2 {
			if seg1 > seg2 {
				return 1
			}
			return -1
		}
	}
	if i == len(a) && j == len(b) {
		return 0
	}
	// libalpm 规则：剩余以无分隔字母开头（如 rc1）更旧，以分隔符或数字开头（如 _rc.1）更新。
	if (i == len(a) && !isAlpha(b[j])) || (i < len(a) && isAlpha(a[i])) {
		return -1
	}
	return 1
}

func verifyCoreArchiveSyncWithPackageGo() error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	pkgPath := filepath.Join(wd, "scripts", "release", "package.go")
	raw, err := os.ReadFile(pkgPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !slices.IsSorted(coreArchiveNames) || len(coreArchiveNames) != 16 {
		return fmt.Errorf("coreArchiveNames must have 16 sorted entries, got %d", len(coreArchiveNames))
	}
	re := regexp.MustCompile(`(?:cliArchive|migArchive):\s*"([^"]+)"`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	pkgArchives := make([]string, 0, len(matches))
	for _, m := range matches {
		pkgArchives = append(pkgArchives, m[1])
	}
	slices.Sort(pkgArchives)
	if !slices.Equal(pkgArchives, coreArchiveNames) {
		return fmt.Errorf("scripts/release/package.go archives (%v) != distgen.go coreArchiveNames (%v)", pkgArchives, coreArchiveNames)
	}
	return nil
}

func syntheticChecksums() map[string]string {
	m := make(map[string]string, len(coreArchiveNames))
	for _, name := range coreArchiveNames {
		sum := sha256.Sum256([]byte("synthetic-xops-archive:" + name))
		m[name] = hex.EncodeToString(sum[:])
	}
	return m
}

func writeSyntheticChecksumsFile(path string, sums map[string]string) error {
	var buf bytes.Buffer
	for _, name := range coreArchiveNames {
		fmt.Fprintf(&buf, "%s  %s\n", sums[name], name)
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func snapshotTree(root string) (map[string][]byte, error) {
	files, err := collectRelativeFiles(root)
	if err != nil {
		return nil, err
	}
	snap := make(map[string][]byte, len(files))
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return nil, err
		}
		snap[rel] = raw
	}
	return snap, nil
}

func verifySnapshotsIdentical(a, b map[string][]byte) error {
	if len(a) != len(b) {
		return fmt.Errorf("rendered file counts differ: %d vs %d", len(a), len(b))
	}
	for rel, rawA := range a {
		rawB, ok := b[rel]
		if !ok {
			return fmt.Errorf("file %s missing on second render", rel)
		}
		if !bytes.Equal(rawA, rawB) {
			return fmt.Errorf("non-deterministic output in %s", rel)
		}
	}
	return nil
}

func collectRelativeFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	slices.Sort(out)
	return out, err
}

func verifyNoUnexpandedPlaceholders(root string) error {
	files, err := collectRelativeFiles(root)
	if err != nil {
		return err
	}
	forbidden := []string{"{{", "}}", "<PLACEHOLDER>", "__TODO__", "FIXME"}
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return err
		}
		text := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				return fmt.Errorf("unexpanded placeholder token %q found in %s", tok, rel)
			}
		}
	}
	return nil
}

func verifyNoMigrateInRenderedTree(root string) error {
	files, err := collectRelativeFiles(root)
	if err != nil {
		return err
	}
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(string(raw)), "xops-migrate") {
			return fmt.Errorf("forbidden xops-migrate reference found in rendered output %s", rel)
		}
	}
	return nil
}

func verifyHomebrewOutput(path, wantVer string, expectExplicitVersion bool, sums map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s := string(raw)
	if strings.Contains(strings.ToLower(s), "xops-migrate") || strings.Contains(s, "resource ") {
		return errors.New("homebrew formula must be xops-only and omit xops-migrate resources")
	}
	required := []string{
		"class Xops < Formula",
		`license "MIT"`,
		"on_macos do",
		"on_linux do",
		"on_arm do",
		"on_intel do",
		"    end\n\n    on_intel do",
		"def install",
		`bin.install "xops"`,
		"test do",
		`require "json"`,
		`JSON.parse(shell_output("#{bin}/xops version --json"))`,
		`delete_prefix("v")`,
	}
	for _, req := range required {
		if !strings.Contains(s, req) {
			return fmt.Errorf("homebrew formula missing %q", req)
		}
	}
	hasExplicitVer := strings.Contains(s, fmt.Sprintf("  version %q\n", wantVer))
	if expectExplicitVersion && !hasExplicitVer {
		return fmt.Errorf("homebrew prerelease formula missing explicit version %q", wantVer)
	}
	if !expectExplicitVersion && strings.Contains(s, "\n  version ") {
		return errors.New("homebrew stable formula must omit redundant top-level version (detected from GitHub release URL)")
	}
	if strings.Count(s, "    end\n\n    on_intel do") != 2 {
		return errors.New("homebrew formula must have a blank line between on_arm and on_intel blocks in both on_macos and on_linux")
	}
	for _, asset := range []string{
		"xops-darwin-arm64.tar.gz",
		"xops-darwin-amd64.tar.gz",
		"xops-linux-aarch64.tar.gz",
		"xops-linux-amd64.tar.gz",
	} {
		if !strings.Contains(s, asset) || !strings.Contains(s, sums[asset]) {
			return fmt.Errorf("homebrew formula missing asset %s or its SHA-256", asset)
		}
	}
	opens, closes := 0, 0
	for line := range strings.SplitSeq(s, "\n") {
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "class ") || strings.HasPrefix(tr, "def ") || strings.HasSuffix(tr, " do") {
			opens++
		}
		if tr == "end" {
			closes++
		}
	}
	if opens != closes || opens == 0 {
		return fmt.Errorf("homebrew ruby block imbalance: opens=%d closes=%d", opens, closes)
	}
	return nil
}

func verifyScoopOutput(path, wantVer string, sums map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rawText := string(raw)
	if strings.Contains(strings.ToLower(rawText), "xops-migrate") {
		return errors.New("scoop manifest must not reference xops-migrate")
	}
	if strings.Contains(rawText, `"hash": ""`) {
		return errors.New("scoop manifest must omit empty hash under autoupdate.architecture")
	}
	var m scoopManifest
	if err := jsonv2.Unmarshal(raw, &m, jsonv2.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("scoop JSON strict unmarshal failed: %w", err)
	}
	if m.Version != wantVer || m.License != projectLicense || m.Description != projectSummary {
		return fmt.Errorf("scoop metadata mismatch: version=%q license=%q description=%q", m.Version, m.License, m.Description)
	}
	if m.Bin != "xops.exe" {
		return fmt.Errorf("scoop bin mismatch: %q", m.Bin)
	}
	want64URL := fmt.Sprintf("https://github.com/%s/releases/download/v%s/xops-windows-amd64.zip", defaultRepo, wantVer)
	wantArmURL := fmt.Sprintf("https://github.com/%s/releases/download/v%s/xops-windows-arm64.zip", defaultRepo, wantVer)
	if m.Architecture.AMD64.URL != want64URL || m.Architecture.AMD64.Hash != sums["xops-windows-amd64.zip"] {
		return fmt.Errorf("scoop 64bit architecture mismatch: %+v", m.Architecture.AMD64)
	}
	if m.Architecture.ARM64.URL != wantArmURL || m.Architecture.ARM64.Hash != sums["xops-windows-arm64.zip"] {
		return fmt.Errorf("scoop arm64 architecture mismatch: %+v", m.Architecture.ARM64)
	}
	wantAuto64 := fmt.Sprintf("https://github.com/%s/releases/download/v$version/xops-windows-amd64.zip", defaultRepo)
	wantAutoArm := fmt.Sprintf("https://github.com/%s/releases/download/v$version/xops-windows-arm64.zip", defaultRepo)
	if m.Autoupdate.Architecture.AMD64.URL != wantAuto64 || m.Autoupdate.Architecture.AMD64.Hash != "" {
		return fmt.Errorf("scoop autoupdate 64bit mismatch: %+v", m.Autoupdate.Architecture.AMD64)
	}
	if m.Autoupdate.Architecture.ARM64.URL != wantAutoArm || m.Autoupdate.Architecture.ARM64.Hash != "" {
		return fmt.Errorf("scoop autoupdate arm64 mismatch: %+v", m.Autoupdate.Architecture.ARM64)
	}
	if m.Checkver != "github" || m.Autoupdate.Hash.URL != "$baseurl/checksums.txt" {
		return fmt.Errorf("scoop checkver/autoupdate metadata mismatch: checkver=%q hash.url=%q", m.Checkver, m.Autoupdate.Hash.URL)
	}
	return nil
}

func verifyAUROutput(dir, wantPkgVer, wantTag string, sums map[string]string, licSHA string) error {
	pbRaw, err := os.ReadFile(filepath.Join(dir, "PKGBUILD"))
	if err != nil {
		return err
	}
	siRaw, err := os.ReadFile(filepath.Join(dir, ".SRCINFO"))
	if err != nil {
		return err
	}
	pb := string(pbRaw)
	si := string(siRaw)

	if len(projectSummary) > 80 || strings.HasSuffix(projectSummary, ".") || strings.Contains(strings.ToLower(projectSummary), "xops") {
		return fmt.Errorf("AUR pkgdesc violates Arch guidelines: %q", projectSummary)
	}
	if strings.Contains(pb, "xops-git") || strings.Contains(si, "xops-git") {
		return errors.New("AUR PKGBUILD/.SRCINFO must not list sibling variant xops-git in conflicts")
	}
	if strings.Contains(strings.ToLower(pb), "xops-migrate") || strings.Contains(strings.ToLower(si), "xops-migrate") {
		return errors.New("AUR PKGBUILD/.SRCINFO must not reference xops-migrate")
	}

	for _, req := range []string{
		"# Maintainer: " + defaultMaintainer,
		"pkgname=xops-bin",
		"pkgver=" + wantPkgVer,
		fmt.Sprintf("pkgdesc=%q", projectSummary),
		"provides=('xops')",
		"conflicts=('xops')",
		"options=('!strip' '!debug')",
		"arch=('x86_64' 'aarch64')",
		`source_x86_64=("xops-${pkgver}-amd64.tar.gz::`,
		`source_aarch64=("xops-${pkgver}-aarch64.tar.gz::`,
		`xops-${pkgver}-LICENSE::`,
		`/usr/bin/xops`,
		`/usr/share/licenses/${pkgname}/LICENSE`,
		`/usr/share/xops/install-channel`,
		`printf 'aur\n'`,
		licSHA,
		sums["xops-linux-amd64.tar.gz"],
		sums["xops-linux-aarch64.tar.gz"],
	} {
		if !strings.Contains(pb, req) {
			return fmt.Errorf("PKGBUILD missing %q", req)
		}
	}

	if strings.Contains(si, "${pkgver}") || strings.Contains(si, "${_tag}") {
		return errors.New(".SRCINFO contains unexpanded shell variable")
	}

	kv := make(map[string][]string)
	for line := range strings.SplitSeq(si, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" {
			continue
		}
		k, v, ok := strings.Cut(tr, " = ")
		if !ok {
			return fmt.Errorf("malformed .SRCINFO line: %q", line)
		}
		kv[k] = append(kv[k], v)
	}
	checks := []struct {
		key  string
		want []string
	}{
		{"pkgbase", []string{"xops-bin"}},
		{"pkgname", []string{"xops-bin"}},
		{"pkgdesc", []string{projectSummary}},
		{"pkgver", []string{wantPkgVer}},
		{"pkgrel", []string{"1"}},
		{"arch", []string{"x86_64", "aarch64"}},
		{"provides", []string{"xops"}},
		{"conflicts", []string{"xops"}},
		{"options", []string{"!strip", "!debug"}},
		{"sha256sums", []string{licSHA}},
		{"sha256sums_x86_64", []string{sums["xops-linux-amd64.tar.gz"]}},
		{"sha256sums_aarch64", []string{sums["xops-linux-aarch64.tar.gz"]}},
	}
	for _, c := range checks {
		if !slices.Equal(kv[c.key], c.want) {
			return fmt.Errorf(".SRCINFO %s mismatch: got %v, want %v", c.key, kv[c.key], c.want)
		}
	}
	if len(kv["source"]) != len(kv["sha256sums"]) ||
		len(kv["source_x86_64"]) != len(kv["sha256sums_x86_64"]) ||
		len(kv["source_aarch64"]) != len(kv["sha256sums_aarch64"]) {
		return errors.New(".SRCINFO source and sha256sums array lengths do not match")
	}
	for _, src := range append(append(slices.Clone(kv["source"]), kv["source_x86_64"]...), kv["source_aarch64"]...) {
		if !strings.Contains(src, wantTag) || !strings.Contains(src, wantPkgVer) {
			return fmt.Errorf(".SRCINFO source entry missing tag %q or pkgver %q: %s", wantTag, wantPkgVer, src)
		}
	}
	return nil
}

func verifyNFPMOutput(dir, wantVer, wantAPKVer string, expectSigned bool) error {
	for file, wantContent := range map[string]string{
		"install-channel-deb": "apt\n",
		"install-channel-rpm": "rpm\n",
		"install-channel-apk": "apk\n",
	} {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return err
		}
		if string(raw) != wantContent {
			return fmt.Errorf("nfpm channel file %s mismatch: got %q, want %q", file, string(raw), wantContent)
		}
	}
	checkQuotedSrc := func(label, yamlText string) error {
		srcCount := 0
		for line := range strings.SplitSeq(yamlText, "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "- src:") {
				srcCount++
				if !strings.HasPrefix(tr, `- src: "`) || !strings.HasSuffix(tr, `"`) {
					return fmt.Errorf("%s has unquoted YAML src path: %q", label, line)
				}
			}
		}
		if srcCount == 0 {
			return fmt.Errorf("%s contains no content src entries", label)
		}
		return nil
	}
	for _, arch := range []string{"amd64", "arm64"} {
		raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("nfpm-%s.yaml", arch)))
		if err != nil {
			return err
		}
		s := string(raw)
		if strings.Contains(s, "\t") {
			return fmt.Errorf("nfpm-%s.yaml must not contain tab characters", arch)
		}
		if strings.Contains(strings.ToLower(s), "xops-migrate") {
			return fmt.Errorf("nfpm-%s.yaml must not reference xops-migrate", arch)
		}
		if strings.Contains(s, "  "+projectSummary+".\n") {
			return fmt.Errorf("nfpm-%s.yaml first description line must not end with a period", arch)
		}
		if err := checkQuotedSrc(fmt.Sprintf("nfpm-%s.yaml", arch), s); err != nil {
			return err
		}
		for _, req := range []string{
			"name: xops",
			"arch: " + arch,
			"platform: linux",
			fmt.Sprintf("version: %q", wantVer),
			"version_schema: semver",
			fmt.Sprintf("maintainer: %q", defaultMaintainer),
			"description: |-\n  " + projectSummary + "\n",
			"license: MIT",
			"dst: /usr/bin/xops",
			"dst: /usr/share/doc/xops/copyright\n    packager: deb",
			"dst: /usr/share/licenses/xops/LICENSE\n    type: license\n    packager: rpm",
			"dst: /usr/share/xops/install-channel",
			"packager: deb",
			"packager: rpm",
			"mode: 0755",
			"mode: 0644",
		} {
			if !strings.Contains(s, req) {
				return fmt.Errorf("nfpm-%s.yaml missing %q", arch, req)
			}
		}
		hasRPMSig := strings.Contains(s, "rpm:\n  signature:")
		if expectSigned && !hasRPMSig {
			return fmt.Errorf("expected signed nfpm-%s.yaml to contain rpm signature", arch)
		}
		if !expectSigned && hasRPMSig {
			return fmt.Errorf("expected unsigned nfpm-%s.yaml to omit rpm signature block", arch)
		}

		apkRaw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("nfpm-apk-%s.yaml", arch)))
		if err != nil {
			return err
		}
		as := string(apkRaw)
		if strings.Contains(as, "\t") {
			return fmt.Errorf("nfpm-apk-%s.yaml must not contain tab characters", arch)
		}
		if strings.Contains(strings.ToLower(as), "xops-migrate") {
			return fmt.Errorf("nfpm-apk-%s.yaml must not reference xops-migrate", arch)
		}
		if strings.Contains(as, "type: license") {
			return fmt.Errorf("nfpm-apk-%s.yaml must not set RPM-only type: license on APK content", arch)
		}
		if err := checkQuotedSrc(fmt.Sprintf("nfpm-apk-%s.yaml", arch), as); err != nil {
			return err
		}
		for _, req := range []string{
			"name: xops",
			"arch: " + arch,
			"platform: linux",
			fmt.Sprintf("version: %q", wantAPKVer),
			"version_schema: none",
			`release: "0"`,
			fmt.Sprintf("maintainer: %q", defaultMaintainer),
			fmt.Sprintf("description: %q", projectSummary),
			"license: MIT",
			"dst: /usr/bin/xops",
			"dst: /usr/share/licenses/xops/LICENSE",
			"dst: /usr/share/xops/install-channel",
			"install-channel-apk",
		} {
			if !strings.Contains(as, req) {
				return fmt.Errorf("nfpm-apk-%s.yaml missing %q", arch, req)
			}
		}
		hasAPKSig := strings.Contains(as, "apk:\n  signature:") && strings.Contains(as, `key_name: "xops-release"`)
		if expectSigned && !hasAPKSig {
			return fmt.Errorf("expected signed nfpm-apk-%s.yaml to contain apk signature", arch)
		}
		if !expectSigned && hasAPKSig {
			return fmt.Errorf("expected unsigned nfpm-apk-%s.yaml to omit apk signature block", arch)
		}
	}
	return nil
}

func verifyLinuxRepoMetaOutput(dir, wantTag string) error {
	repoRaw, err := os.ReadFile(filepath.Join(dir, "rpm", "xops.repo"))
	if err != nil {
		return err
	}
	rs := string(repoRaw)
	for _, req := range []string{
		"[xops]",
		"baseurl=https://wentf9.github.io/xops-packages/rpm/$basearch",
		"enabled=1",
		"gpgcheck=1",
		"repo_gpgcheck=1",
		"gpgkey=https://wentf9.github.io/xops-packages/gpg.key",
	} {
		if !strings.Contains(rs, req) {
			return fmt.Errorf("xops.repo missing %q", req)
		}
	}

	idxRaw, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		return err
	}
	idx := string(idxRaw)
	for _, req := range []string{
		wantTag,
		"Each package installs <code>xops</code> into <code>/usr/bin</code>.",
		"https://wentf9.github.io/xops-packages/gpg.key",
		"https://wentf9.github.io/xops-packages/xops-release.rsa.pub",
		"sudo install -d -m 0755 /etc/apt/keyrings",
		"sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg",
		"sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg",
		"deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] https://wentf9.github.io/xops-packages/apt stable main",
		"https://wentf9.github.io/xops-packages/rpm/xops.repo",
		"wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub",
		"grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' &gt;&gt; /etc/apk/repositories",
	} {
		if !strings.Contains(idx, req) {
			return fmt.Errorf("index.html missing %q", req)
		}
	}
	for _, forbidden := range []string{
		"/usr/share/keyrings/",
		"sudo wget",
		"sudo tee -a /etc/apk/repositories",
		"xops-migrate",
	} {
		if strings.Contains(idx, forbidden) {
			return fmt.Errorf("index.html must not contain legacy snippet %q", forbidden)
		}
	}
	return nil
}

func verifyMergeChecksumsSelfTest(tmpDir string) error {
	distDir := filepath.Join(tmpDir, "merge-dist")
	pkgDir := filepath.Join(tmpDir, "merge-pkg")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		return err
	}
	var coreBuf bytes.Buffer
	for _, name := range coreArchiveNames {
		p := filepath.Join(distDir, name)
		if err := os.WriteFile(p, []byte("core-payload:"+name), 0o644); err != nil {
			return err
		}
		sum, err := sha256File(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&coreBuf, "%s  %s\n", sum, name)
	}
	if err := os.WriteFile(filepath.Join(distDir, "checksums.txt"), coreBuf.Bytes(), 0o644); err != nil {
		return err
	}

	pkgNames := []string{
		"xops_2.4.1_amd64.deb",
		"xops_2.4.1_arm64.deb",
		"xops-2.4.1-1.x86_64.rpm",
		"xops-2.4.1-1.aarch64.rpm",
		"xops_2.4.1-r0_x86_64.apk",
		"xops_2.4.1-r0_aarch64.apk",
	}
	for _, name := range pkgNames {
		if err := os.WriteFile(filepath.Join(pkgDir, name), []byte("pkg-payload:"+name), 0o644); err != nil {
			return err
		}
	}

	outCS := filepath.Join(pkgDir, "checksums.txt")
	if err := mergeChecksums(distDir, pkgDir, outCS); err != nil {
		return fmt.Errorf("merge-checksums valid case failed: %w", err)
	}
	mergedRaw, err := os.ReadFile(outCS)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(mergedRaw), "\n"), "\n")
	if len(lines) != 22 {
		return fmt.Errorf("expected 22 merged checksum lines, got %d", len(lines))
	}
	var prev string
	for _, line := range lines {
		parts := strings.Split(line, "  ")
		if len(parts) != 2 || !sha256RE.MatchString(parts[0]) {
			return fmt.Errorf("malformed merged checksum line: %q", line)
		}
		if prev != "" && parts[1] <= prev {
			return fmt.Errorf("merged checksums not strictly sorted: %q after %q", parts[1], prev)
		}
		prev = parts[1]
	}

	prePkgDir := filepath.Join(tmpDir, "merge-pkg-pre")
	if err := os.MkdirAll(prePkgDir, 0o755); err != nil {
		return err
	}
	prePkgNames := []string{
		"xops_2.4.1.rc.1_amd64.deb",
		"xops_2.4.1.rc.1_arm64.deb",
		"xops-2.4.1.rc.1-1.x86_64.rpm",
		"xops-2.4.1.rc.1-1.aarch64.rpm",
		"xops_2.4.1_rc1-r0_x86_64.apk",
		"xops_2.4.1_rc1-r0_aarch64.apk",
	}
	for _, name := range prePkgNames {
		if err := os.WriteFile(filepath.Join(prePkgDir, name), []byte("pre-pkg-payload:"+name), 0o644); err != nil {
			return err
		}
	}
	preOutCS := filepath.Join(prePkgDir, "checksums.txt")
	if err := mergeChecksums(distDir, prePkgDir, preOutCS); err != nil {
		return fmt.Errorf("merge-checksums normalized prerelease case failed: %w", err)
	}
	preMergedRaw, err := os.ReadFile(preOutCS)
	if err != nil {
		return err
	}
	if strings.Contains(string(preMergedRaw), "~") {
		return errors.New("normalized prerelease checksums.txt must not contain '~'")
	}
	preLines := strings.Split(strings.TrimSuffix(string(preMergedRaw), "\n"), "\n")
	if len(preLines) != 22 {
		return fmt.Errorf("expected 22 normalized prerelease checksum lines, got %d", len(preLines))
	}

	tildePkgDir := filepath.Join(tmpDir, "merge-pkg-tilde")
	if err := os.MkdirAll(tildePkgDir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{
		"xops_2.4.1~rc.1_amd64.deb",
		"xops_2.4.1~rc.1_arm64.deb",
		"xops-2.4.1~rc.1-1.x86_64.rpm",
		"xops-2.4.1~rc.1-1.aarch64.rpm",
		"xops_2.4.1_rc1-r0_x86_64.apk",
		"xops_2.4.1_rc1-r0_aarch64.apk",
	} {
		if err := os.WriteFile(filepath.Join(tildePkgDir, name), []byte("tilde-payload:"+name), 0o644); err != nil {
			return err
		}
	}
	if err := mergeChecksums(distDir, tildePkgDir, filepath.Join(tildePkgDir, "checksums.txt")); err == nil {
		return errors.New("expected merge-checksums to reject unnormalized '~' prerelease package filename")
	}

	badVet := filepath.Join(pkgDir, "xopsvet-linux.deb")
	if err := os.WriteFile(badVet, []byte("bad"), 0o644); err != nil {
		return err
	}
	if err := mergeChecksums(distDir, pkgDir, outCS); err == nil {
		return errors.New("expected merge-checksums to reject xopsvet file")
	}
	_ = os.Remove(badVet)

	badExt := filepath.Join(pkgDir, "notes.txt")
	if err := os.WriteFile(badExt, []byte("bad"), 0o644); err != nil {
		return err
	}
	if err := mergeChecksums(distDir, pkgDir, outCS); err == nil {
		return errors.New("expected merge-checksums to reject unknown extension")
	}
	_ = os.Remove(badExt)

	armDeb := filepath.Join(pkgDir, "xops_2.4.1_arm64.deb")
	_ = os.Remove(armDeb)
	if err := mergeChecksums(distDir, pkgDir, outCS); err == nil {
		return errors.New("expected merge-checksums to reject missing arm64 deb")
	}
	if err := os.WriteFile(armDeb, []byte("pkg-payload:xops_2.4.1_arm64.deb"), 0o644); err != nil {
		return err
	}

	tampered := strings.Repeat("0", 64) + coreBuf.String()[64:]
	if err := os.WriteFile(filepath.Join(distDir, "checksums.txt"), []byte(tampered), 0o644); err != nil {
		return err
	}
	if err := mergeChecksums(distDir, pkgDir, outCS); err == nil {
		return errors.New("expected merge-checksums to reject tampered dist/checksums.txt")
	}
	return nil
}
