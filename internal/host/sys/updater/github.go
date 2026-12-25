package updater

import (
	"context"
	"crypto/tls"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	DefaultRepo       = "wentf9/xops-cli"
	DefaultAPIBaseURL = "https://api.github.com"

	maxReleaseJSONBytes       int64 = 4 << 20
	maxChecksumsBytes         int64 = 1 << 20
	maxArchiveBytes           int64 = 256 << 20
	maxHTTPRedirects                = 10
	defaultHTTPRequestTimeout       = 300 * time.Second
)

type GitHubRelease struct {
	TagName    string        `json:"tag_name"`
	HTMLURL    string        `json:"html_url"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []GitHubAsset `json:"assets"`
}

type GitHubAsset struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	Size               int64  `json:"size"`
}

func ValidateRepo(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	owner, name, ok := strings.Cut(trimmed, "/")
	if !ok || strings.Contains(name, "/") || !isSafeRepoSegment(owner) || !isSafeRepoSegment(name) {
		return "", i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterInvalidRepo, i18n.BoundStr("repo", raw))
	}
	return owner + "/" + name, nil
}

func isSafeRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 100 {
		return false
	}
	for i := range len(seg) {
		ch := seg[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return false
		}
	}
	return true
}

func newSecureHTTPClient(baseTransport http.RoundTripper, apiBaseURL string, extraHosts []string) *http.Client {
	transport := baseTransport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       30 * time.Second,
			MaxIdleConns:          4,
		}
	}
	allowedHosts := buildAllowedRedirectHosts(apiBaseURL, extraHosts)
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return validateRedirect(req, via, allowedHosts)
		},
	}
}

func buildAllowedRedirectHosts(apiBaseURL string, extraHosts []string) []string {
	hosts := []string{
		"github.com",
		"api.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
	}
	if parsed, err := url.Parse(strings.TrimSpace(apiBaseURL)); err == nil {
		if h := netaddr.ToLowerASCII(parsed.Hostname()); h != "" && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	for _, raw := range extraHosts {
		h := netaddr.ToLowerASCII(strings.TrimSpace(raw))
		if h != "" && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func validateRedirect(req *http.Request, via []*http.Request, allowedHosts []string) error {
	if len(via) >= maxHTTPRedirects {
		return i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterRedirectBlocked, i18n.BoundStr("url", sanitizeURLForError(req.URL)))
	}
	if req.URL.User != nil || !netaddr.EqualFoldASCII(req.URL.Scheme, "https") {
		return i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterRedirectBlocked, i18n.BoundStr("url", sanitizeURLForError(req.URL)))
	}
	host := netaddr.ToLowerASCII(req.URL.Hostname())
	if !slices.Contains(allowedHosts, host) {
		return i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterRedirectBlocked, i18n.BoundStr("url", sanitizeURLForError(req.URL)))
	}
	if redirectLeftOriginHost(req.URL.Host, via) {
		req.Header.Del("Authorization")
	}
	return nil
}

func redirectLeftOriginHost(targetHost string, via []*http.Request) bool {
	if len(via) == 0 {
		return false
	}
	originHost := via[0].URL.Host
	if !netaddr.EqualFoldASCII(targetHost, originHost) {
		return true
	}
	for _, prev := range via[1:] {
		if !netaddr.EqualFoldASCII(prev.URL.Host, originHost) {
			return true
		}
	}
	return false
}

func apiBaseHost(apiBaseURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(apiBaseURL))
	if err != nil {
		return ""
	}
	return parsed.Host
}

func sanitizeURLForError(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	cp.RawQuery = ""
	cp.Fragment = ""
	return cp.String()
}

func lookupGitHubToken(env ports.EnvPort) string {
	if env == nil {
		return ""
	}
	for _, key := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if v, ok := env.LookupEnv(key); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func (u *Upgrader) fetchRelease(ctx context.Context, client *http.Client, repo, tag string) (GitHubRelease, error) {
	endpoint := strings.TrimRight(u.apiBaseURL, "/") + "/repos/" + repo + "/releases/latest"
	if tag != "" {
		endpoint = strings.TrimRight(u.apiBaseURL, "/") + "/repos/" + repo + "/releases/tags/" + url.PathEscape(tag)
	}
	token := lookupGitHubToken(u.env)
	body, err := u.doBoundedGET(ctx, client, endpoint, "application/vnd.github+json", token, maxReleaseJSONBytes)
	if err != nil {
		return GitHubRelease{}, err
	}
	var rel GitHubRelease
	if err := jsonv2.Unmarshal(body, &rel); err != nil {
		return GitHubRelease{}, i18n.WrapS(ErrInvalidRelease, err, i18n.KeyHostUpdaterReleaseDecodeFailed)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return GitHubRelease{}, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterReleaseTagEmpty)
	}
	return rel, nil
}

func (u *Upgrader) downloadAsset(ctx context.Context, client *http.Client, releaseTag string, asset GitHubAsset, maxBytes int64) ([]byte, error) {
	token := lookupGitHubToken(u.env)
	targetURL := strings.TrimSpace(asset.BrowserDownloadURL)
	accept := "application/octet-stream"
	authToken := ""
	if token != "" && strings.TrimSpace(asset.URL) != "" {
		assetURL := strings.TrimSpace(asset.URL)
		parsedAssetURL, err := parseAllowedHTTPSURL(assetURL, buildAllowedRedirectHosts(u.apiBaseURL, u.allowedRedirectHosts))
		if err != nil {
			return nil, err
		}
		apiHost := apiBaseHost(u.apiBaseURL)
		if apiHost == "" || !netaddr.EqualFoldASCII(parsedAssetURL.Host, apiHost) {
			return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterURLBlocked, i18n.BoundStr("url", sanitizeURLForError(parsedAssetURL)))
		}
		targetURL = assetURL
		authToken = token
	}
	if targetURL == "" {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterAssetNotFound, i18n.BoundStr("version", releaseTag), i18n.BoundStr("asset", asset.Name))
	}
	return u.doBoundedGET(ctx, client, targetURL, accept, authToken, maxBytes)
}

func parseAllowedHTTPSURL(rawURL string, allowedHosts []string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed == nil {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterURLBlocked, i18n.BoundStr("url", rawURL))
	}
	if parsed.User != nil || !netaddr.EqualFoldASCII(parsed.Scheme, "https") {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterURLBlocked, i18n.BoundStr("url", sanitizeURLForError(parsed)))
	}
	host := netaddr.ToLowerASCII(parsed.Hostname())
	if !slices.Contains(allowedHosts, host) {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterURLBlocked, i18n.BoundStr("url", sanitizeURLForError(parsed)))
	}
	return parsed, nil
}

func (u *Upgrader) withRequestTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := u.requestTimeout
	if timeout <= 0 {
		timeout = defaultHTTPRequestTimeout
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= timeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func (u *Upgrader) doBoundedGET(
	ctx context.Context,
	client *http.Client,
	rawURL, accept, token string,
	maxBytes int64,
) ([]byte, error) {
	allowedHosts := buildAllowedRedirectHosts(u.apiBaseURL, u.allowedRedirectHosts)
	parsed, err := parseAllowedHTTPSURL(rawURL, allowedHosts)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := u.withRequestTimeout(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyHostUpdaterRequestFailed, i18n.BoundStr("url", sanitizeURLForError(parsed)))
	}
	req.Header.Set("User-Agent", "xops-cli/"+u.currentVersion)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if apiHost := apiBaseHost(u.apiBaseURL); token != "" && apiHost != "" && netaddr.EqualFoldASCII(parsed.Host, apiHost) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, mapHTTPRequestError(err, parsed)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterHTTPStatus, i18n.Str("status", formatHTTPStatus(resp.StatusCode)), i18n.BoundStr("url", sanitizeURLForError(parsed)))
	}
	lr := io.Reader(resp.Body)
	if maxBytes < math.MaxInt64 {
		lr = io.LimitReader(resp.Body, maxBytes+1)
	}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, mapHTTPRequestError(err, parsed)
	}
	if ctxErr := reqCtx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if int64(len(data)) > maxBytes {
		return nil, i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterResponseTooLarge, i18n.BoundStr("url", sanitizeURLForError(parsed)), i18n.Int64("max", maxBytes))
	}
	return data, nil
}

func mapHTTPRequestError(err error, parsed *url.URL) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	if errors.Is(err, ErrInvalidRelease) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return i18n.Wrap(err, i18n.KeyHostUpdaterRequestFailed, i18n.BoundStr("url", sanitizeURLForError(parsed)))
}
