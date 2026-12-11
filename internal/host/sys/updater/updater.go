package updater

import (
	"context"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	ActionCheck             = "check"
	ActionUpToDate          = "up_to_date"
	ActionUpgraded          = "upgraded"
	ActionManagedExternally = "managed_externally"
)

type BinaryVerifier func(ctx context.Context, stagedPath string, expectedVersion string) error

type Config struct {
	CurrentVersion       string
	CurrentCommit        string
	ScopedFS             ports.ScopedRootFS
	Env                  ports.EnvPort
	Clock                ports.Clock
	Entropy              ports.Entropy
	HomeDir              pathalg.LocalDir
	StateDir             pathalg.LocalDir
	ResolveExecutable    func() (string, error)
	ResolvePhysical      func(string) (string, error)
	VerifyBinary         BinaryVerifier
	HTTPClient           *http.Client
	HTTPTransport        http.RoundTripper
	APIBaseURL           string
	AllowedRedirectHosts []string
	TargetGOOS           string
	TargetGOARCH         string
	SystemRoot           string
}

type Request struct {
	CheckOnly bool
	Version   string
	Repo      string
	Force     bool
}

type Result struct {
	Action                string         `json:"action"`
	Channel               InstallChannel `json:"channel"`
	CurrentVersion        string         `json:"current_version"`
	TargetVersion         string         `json:"target_version"`
	UpdateAvailable       bool           `json:"update_available"`
	Repo                  string         `json:"repo"`
	BinaryPath            string         `json:"binary_path"`
	AssetName             string         `json:"asset_name"`
	SHA256                string         `json:"sha256"`
	ReleaseURL            string         `json:"release_url"`
	PackageManagerCommand string         `json:"package_manager_command,omitzero"`
}

//xops:opaque
//xops:failclosed
type Upgrader struct {
	currentVersion       string
	currentCommit        string
	scopedFS             ports.ScopedRootFS
	env                  ports.EnvPort
	clock                ports.Clock
	entropy              ports.Entropy
	homeDir              pathalg.LocalDir
	stateDir             pathalg.LocalDir
	resolveExe           func() (string, error)
	resolvePhysical      func(string) (string, error)
	verifyBinary         BinaryVerifier
	httpClient           *http.Client
	httpTransport        http.RoundTripper
	apiBaseURL           string
	allowedRedirectHosts []string
	goos                 string
	goarch               string
	sysRoot              string
	requestTimeout       time.Duration
	valid                bool
}

func NewUpgrader(cfg Config) (*Upgrader, error) {
	if cfg.ScopedFS == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostUpdaterNotInitialized)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = sys.NewSystemClock()
	}
	entropy := cfg.Entropy
	if entropy == nil {
		entropy = sys.NewCryptoEntropy()
	}
	resolveExe := cfg.ResolveExecutable
	if resolveExe == nil {
		resolveExe = sys.ResolveSelfExecutable
	}
	resolvePhys := cfg.ResolvePhysical
	if resolvePhys == nil {
		resolvePhys = osfs.ResolvePhysicalPath
	}
	verify := cfg.VerifyBinary
	if verify == nil {
		verify = defaultVerifyStagedBinary
	}
	apiBase := strings.TrimSpace(cfg.APIBaseURL)
	if apiBase == "" {
		apiBase = DefaultAPIBaseURL
	}
	goos := strings.TrimSpace(cfg.TargetGOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(cfg.TargetGOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	sysRoot := cfg.SystemRoot
	if sysRoot == "" {
		sysRoot = defaultSystemRootOS()
	}
	curVer := strings.TrimSpace(cfg.CurrentVersion)
	if curVer == "" {
		curVer = "dev"
	}
	return &Upgrader{
		currentVersion:       curVer,
		currentCommit:        strings.TrimSpace(cfg.CurrentCommit),
		scopedFS:             cfg.ScopedFS,
		env:                  cfg.Env,
		clock:                clock,
		entropy:              entropy,
		homeDir:              cfg.HomeDir,
		stateDir:             cfg.StateDir,
		resolveExe:           resolveExe,
		resolvePhysical:      resolvePhys,
		verifyBinary:         verify,
		httpClient:           cfg.HTTPClient,
		httpTransport:        cfg.HTTPTransport,
		apiBaseURL:           apiBase,
		allowedRedirectHosts: append([]string(nil), cfg.AllowedRedirectHosts...),
		goos:                 goos,
		goarch:               goarch,
		sysRoot:              sysRoot,
		requestTimeout:       defaultHTTPRequestTimeout,
		valid:                true,
	}, nil
}

func (u *Upgrader) Run(ctx context.Context, req Request) (Result, error) {
	if u == nil || !u.valid {
		return Result{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostUpdaterNotInitialized)
	}
	if ctx == nil {
		return Result{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	det, err := u.detectChannel()
	if err != nil {
		return Result{}, err
	}
	repo, targetTag, target, err := u.prepareTarget(req, det)
	if err != nil {
		return Result{}, err
	}
	if !req.CheckOnly {
		if managedRes, guardErr := u.checkPreApplyGuards(req, det, repo); guardErr != nil {
			return managedRes, guardErr
		}
	}

	client := u.httpClient
	if client == nil {
		client = newSecureHTTPClient(u.httpTransport, u.apiBaseURL, u.allowedRedirectHosts)
		defer client.CloseIdleConnections()
	}

	rel, cliAsset, err := u.resolveReleaseAndAsset(ctx, client, repo, targetTag, target.cliArchive)
	if err != nil {
		return Result{}, err
	}
	updateAvail, err := u.isUpdateAvailable(rel.TagName, targetTag)
	if err != nil {
		return Result{}, err
	}
	digestHint, _ := ParseSHA256Digest(cliAsset.Digest)
	baseRes := Result{
		Channel:               det.Channel,
		CurrentVersion:        u.currentVersion,
		TargetVersion:         rel.TagName,
		UpdateAvailable:       updateAvail,
		Repo:                  repo,
		BinaryPath:            det.ResolvedBinaryPath,
		AssetName:             cliAsset.Name,
		SHA256:                digestHint,
		ReleaseURL:            rel.HTMLURL,
		PackageManagerCommand: det.PackageManagerCommand,
	}
	if req.CheckOnly {
		baseRes.Action = ActionCheck
		return baseRes, nil
	}
	if !updateAvail && !req.Force {
		baseRes.Action = ActionUpToDate
		return baseRes, nil
	}

	return u.applyWithLock(ctx, client, det, target, rel, cliAsset, baseRes)
}

func (u *Upgrader) prepareTarget(req Request, det ChannelDetection) (repo, targetTag string, target platformTarget, err error) {
	rawRepo := strings.TrimSpace(req.Repo)
	if rawRepo == "" && det.Receipt != nil && strings.TrimSpace(det.Receipt.Repo) != "" {
		rawRepo = strings.TrimSpace(det.Receipt.Repo)
	}
	if rawRepo == "" {
		rawRepo = DefaultRepo
	}
	repo, err = ValidateRepo(rawRepo)
	if err != nil {
		return "", "", platformTarget{}, err
	}
	if strings.TrimSpace(req.Version) != "" {
		targetTag, err = NormalizeTag(req.Version)
		if err != nil {
			return "", "", platformTarget{}, err
		}
	}
	target, err = lookupPlatformTarget(u.goos, u.goarch)
	if err != nil {
		return "", "", platformTarget{}, err
	}
	return repo, targetTag, target, nil
}

func (u *Upgrader) checkPreApplyGuards(req Request, det ChannelDetection, repo string) (Result, error) {
	if det.Managed {
		res := Result{
			Action:                ActionManagedExternally,
			Channel:               det.Channel,
			CurrentVersion:        u.currentVersion,
			Repo:                  repo,
			BinaryPath:            det.ResolvedBinaryPath,
			PackageManagerCommand: det.PackageManagerCommand,
		}
		if det.PackageManagerCommand != "" {
			return res, i18n.EF(ErrManagedByPackageManager, i18n.KeyHostUpdaterManagedHint, i18n.Str("channel", det.Channel.String()), i18n.BoundStr("command", det.PackageManagerCommand))
		}
		return res, i18n.EF(ErrManagedByPackageManager, i18n.KeyHostUpdaterManagedNoCmd, i18n.Str("channel", det.Channel.String()))
	}
	if det.Channel != ChannelScript && !req.Force {
		return Result{}, i18n.E(i18n.KeyHostUpdaterUnknownChannel, i18n.BoundStr("path", det.ResolvedBinaryPath))
	}
	if u.isDevBuild() && strings.TrimSpace(req.Version) == "" && !req.Force {
		return Result{}, ErrDevBuildGuard
	}
	return Result{}, nil
}

func (u *Upgrader) isDevBuild() bool {
	if IsDevVersion(u.currentVersion) {
		return true
	}
	return buildinfo.HasDirtyMarker(u.currentCommit)
}

func (u *Upgrader) isUpdateAvailable(targetTag, explicitTag string) (bool, error) {
	devBuild := u.isDevBuild()
	if explicitTag != "" {
		if devBuild {
			return true, nil
		}
		return !exactSemVerMatches(u.currentVersion, explicitTag), nil
	}
	baseline, _, hasBaseline := buildinfo.ClassifyVersion(u.currentVersion)
	if !hasBaseline {
		return true, nil
	}
	cmpVal, err := CompareStrings(targetTag, baseline)
	if err != nil {
		return false, err
	}
	return cmpVal > 0, nil
}

func (u *Upgrader) resolveReleaseAndAsset(
	ctx context.Context,
	client *http.Client,
	repo, targetTag, assetName string,
) (GitHubRelease, GitHubAsset, error) {
	rel, err := u.fetchRelease(ctx, client, repo, targetTag)
	if err != nil {
		return GitHubRelease{}, GitHubAsset{}, err
	}
	if rel.Draft {
		return GitHubRelease{}, GitHubAsset{}, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterReleaseDraft, i18n.BoundStr("version", rel.TagName))
	}
	if _, err := ParseSemVer(rel.TagName); err != nil {
		return GitHubRelease{}, GitHubAsset{}, err
	}
	if targetTag != "" && !exactSemVerMatches(rel.TagName, targetTag) {
		return GitHubRelease{}, GitHubAsset{}, i18n.EF(
			ErrInvalidRelease,
			i18n.KeyHostUpdaterReleaseTagMismatch,
			i18n.BoundStr("want", targetTag),
			i18n.BoundStr("got", rel.TagName),
		)
	}
	asset, ok := findReleaseAsset(rel.Assets, assetName)
	if !ok {
		return GitHubRelease{}, GitHubAsset{}, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterAssetNotFound, i18n.BoundStr("version", rel.TagName), i18n.BoundStr("asset", assetName))
	}
	return rel, asset, nil
}

func exactSemVerMatches(gotRaw, wantRaw string) bool {
	got, ok := parseSemVerPure(gotRaw)
	if !ok {
		return false
	}
	want, ok := parseSemVerPure(wantRaw)
	if !ok {
		return false
	}
	return Compare(got, want) == 0 && (want.Build == "" || got.Build == want.Build)
}

func parseSemVerPure(raw string) (SemVer, bool) {
	trimmed := strings.TrimSpace(raw)
	body := strings.TrimPrefix(trimmed, "v")
	if body == "" {
		return SemVer{}, false
	}
	coreAndPre, build, hasBuild := strings.Cut(body, "+")
	if hasBuild && !isValidDotIdentifiers(build, false) {
		return SemVer{}, false
	}
	corePart, prePart, hasPre := strings.Cut(coreAndPre, "-")
	if hasPre && !isValidDotIdentifiers(prePart, true) {
		return SemVer{}, false
	}
	major, minor, patch, ok := parseSemVerCore(corePart)
	if !ok {
		return SemVer{}, false
	}
	var pre []string
	if hasPre {
		pre = strings.Split(prePart, ".")
	}
	return SemVer{Major: major, Minor: minor, Patch: patch, PreRelease: pre, Build: build, Raw: trimmed, Valid: true}, true
}

func findReleaseAsset(assets []GitHubAsset, name string) (GitHubAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return GitHubAsset{}, false
}

func (u *Upgrader) applyWithLock(
	ctx context.Context,
	client *http.Client,
	det ChannelDetection,
	target platformTarget,
	rel GitHubRelease,
	cliAsset GitHubAsset,
	res Result,
) (Result, error) {
	installDir, err := pathalg.ParseLocalDir(filepath.Dir(det.ResolvedBinaryPath))
	if err != nil {
		return Result{}, i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", det.ResolvedBinaryPath))
	}
	var out Result
	lockErr := u.withUpgradeLock(func() error {
		applied, err := u.downloadAndSwap(ctx, client, det, installDir, target, rel, cliAsset, res)
		if err != nil {
			return err
		}
		out = applied
		return nil
	})
	if lockErr != nil {
		return Result{}, lockErr
	}
	return out, nil
}

func (u *Upgrader) downloadAndSwap(
	ctx context.Context,
	client *http.Client,
	det ChannelDetection,
	installDir pathalg.LocalDir,
	target platformTarget,
	rel GitHubRelease,
	cliAsset GitHubAsset,
	res Result,
) (Result, error) {
	checksums, err := u.loadOptionalChecksums(ctx, client, rel)
	if err != nil {
		return Result{}, err
	}
	cliTargetName := filepath.Base(det.ResolvedBinaryPath)
	verifiedHash, err := u.fetchVerifyAndReplace(ctx, client, installDir, cliTargetName, target.cliEntry, cliAsset, checksums, rel.TagName)
	if err != nil {
		return Result{}, err
	}
	res.SHA256 = verifiedHash

	rec := InstallReceipt{
		SchemaVersion:    ReceiptSchemaVersion,
		InstallMethod:    ReceiptInstallMethodScript,
		Repo:             res.Repo,
		InstallDir:       filepath.Dir(det.ResolvedBinaryPath),
		BinaryPath:       det.ResolvedBinaryPath,
		InstalledVersion: rel.TagName,
		InstalledAt:      u.clock.Now().UTC().Format(time.RFC3339),
	}
	if err := u.writeReceipt(rec); err != nil {
		return Result{}, err
	}
	res.Action = ActionUpgraded
	res.Channel = ChannelScript
	return res, nil
}

func (u *Upgrader) loadOptionalChecksums(ctx context.Context, client *http.Client, rel GitHubRelease) (map[string]string, error) {
	csAsset, ok := findReleaseAsset(rel.Assets, checksumsAssetName)
	if !ok {
		return nil, nil
	}
	raw, err := u.downloadAsset(ctx, client, rel.TagName, csAsset, maxChecksumsBytes)
	if err != nil {
		return nil, err
	}
	return ParseChecksumsFile(raw), nil
}

func (u *Upgrader) fetchVerifyAndReplace(
	ctx context.Context,
	client *http.Client,
	installDir pathalg.LocalDir,
	targetName, archiveEntry string,
	asset GitHubAsset,
	checksums map[string]string,
	expectedVersion string,
) (string, error) {
	expectedSum, err := ResolveExpectedSHA256(asset, checksums)
	if err != nil {
		return "", err
	}
	archiveBytes, err := u.downloadAsset(ctx, client, expectedVersion, asset, maxArchiveBytes)
	if err != nil {
		return "", err
	}
	verifiedHash, err := VerifySHA256(asset.Name, archiveBytes, expectedSum)
	if err != nil {
		return "", err
	}
	binBytes, err := ExtractSingleBinary(asset.Name, archiveBytes, archiveEntry, maxArchiveBytes)
	if err != nil {
		return "", err
	}
	if err := replaceBinaryOS(ctx, u.scopedFS, u.entropy, installDir, targetName, binBytes, expectedVersion, u.verifyBinary); err != nil {
		return "", err
	}
	return verifiedHash, nil
}

var _ ports.PermissionTightener = (*osfs.ScopedFS)(nil)
