package updater

import (
	"path/filepath"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxChannelMarkerBytes  int64 = 128
	maxOSReleaseBytes      int64 = 8 << 10
	installChannelFileName       = "install-channel"
	osReleaseFileName            = "os-release"
)

//xops:failclosed
type InstallChannel string

const (
	ChannelUnspecified InstallChannel = ""
	ChannelScript      InstallChannel = "script"
	ChannelHomebrew    InstallChannel = "homebrew"
	ChannelScoop       InstallChannel = "scoop"
	ChannelChocolatey  InstallChannel = "chocolatey"
	ChannelAPT         InstallChannel = "apt"
	ChannelRPM         InstallChannel = "rpm"
	ChannelAPK         InstallChannel = "apk"
	ChannelAUR         InstallChannel = "aur"
	ChannelWinget      InstallChannel = "winget"
	ChannelNix         InstallChannel = "nix"
	ChannelPkg         InstallChannel = "pkg"
	ChannelUnknown     InstallChannel = "unknown"
)

func (c InstallChannel) String() string {
	switch c {
	case ChannelScript, ChannelHomebrew, ChannelScoop, ChannelChocolatey,
		ChannelAPT, ChannelRPM, ChannelAPK, ChannelAUR,
		ChannelWinget, ChannelNix, ChannelPkg, ChannelUnknown:
		return string(c)
	case ChannelUnspecified:
		return string(ChannelUnknown)
	default:
		return string(ChannelUnknown)
	}
}

func (c InstallChannel) IsPackageManager() bool {
	switch c {
	case ChannelHomebrew, ChannelScoop, ChannelChocolatey,
		ChannelAPT, ChannelRPM, ChannelAPK, ChannelAUR,
		ChannelWinget, ChannelNix, ChannelPkg:
		return true
	case ChannelScript, ChannelUnknown, ChannelUnspecified:
		return false
	default:
		return false
	}
}

func (c InstallChannel) AllowsSelfUpgrade() bool {
	switch c {
	case ChannelScript:
		return true
	case ChannelHomebrew, ChannelScoop, ChannelChocolatey,
		ChannelAPT, ChannelRPM, ChannelAPK, ChannelAUR,
		ChannelWinget, ChannelNix, ChannelPkg, ChannelUnknown, ChannelUnspecified:
		return false
	default:
		return false
	}
}

func (c InstallChannel) UpgradeCommand() string {
	switch c {
	case ChannelHomebrew:
		return "brew upgrade wentf9/tap/xops"
	case ChannelScoop:
		return "scoop update xops"
	case ChannelChocolatey:
		return "choco upgrade xops"
	case ChannelWinget:
		return "winget upgrade xops"
	case ChannelAPT:
		return "sudo apt update && sudo apt upgrade xops"
	case ChannelRPM:
		return "sudo dnf upgrade xops"
	case ChannelAPK:
		return "apk upgrade xops"
	case ChannelAUR:
		return "yay -S xops-bin"
	case ChannelPkg:
		return "pkg upgrade xops"
	case ChannelScript, ChannelNix, ChannelUnknown, ChannelUnspecified:
		return ""
	default:
		return ""
	}
}

type ChannelDetection struct {
	Channel               InstallChannel
	Managed               bool
	PackageManagerCommand string
	Receipt               *InstallReceipt
	ResolvedBinaryPath    string
}

func (u *Upgrader) detectChannel() (ChannelDetection, error) {
	rawExe, err := u.resolveExe()
	if err != nil {
		return ChannelDetection{}, err
	}
	resolved := rawExe
	if phys := u.resolvePathBestEffort(rawExe); phys != "" {
		resolved = phys
	}
	normSlash := normalizeMatchPath(resolved)
	rawSlash := normalizeMatchPath(rawExe)

	if ch, ok := u.detectManagedPM(resolved, rawExe, normSlash, rawSlash); ok {
		return managedDetection(ch, resolved), nil
	}

	if isUnixSystemBinPath(normSlash) || isUnixSystemBinPath(rawSlash) {
		ch := u.detectSystemLinuxChannel()
		return managedDetection(ch, resolved), nil
	}

	receipt := u.loadMatchingReceipt(resolved, rawExe)

	if receipt == nil && u.goos == "freebsd" && (isFreeBSDLocalBinPath(normSlash) || isFreeBSDLocalBinPath(rawSlash)) {
		return managedDetection(ChannelPkg, resolved), nil
	}

	if receipt != nil {
		return ChannelDetection{
			Channel:            ChannelScript,
			Managed:            false,
			Receipt:            receipt,
			ResolvedBinaryPath: resolved,
		}, nil
	}

	if u.isUserScriptLocation(resolved) {
		return ChannelDetection{
			Channel:            ChannelScript,
			Managed:            false,
			ResolvedBinaryPath: resolved,
		}, nil
	}

	return ChannelDetection{
		Channel:            ChannelUnknown,
		Managed:            false,
		ResolvedBinaryPath: resolved,
	}, nil
}

func managedDetection(ch InstallChannel, resolvedPath string) ChannelDetection {
	return ChannelDetection{
		Channel:               ch,
		Managed:               true,
		PackageManagerCommand: ch.UpgradeCommand(),
		ResolvedBinaryPath:    resolvedPath,
	}
}

func normalizeMatchPath(p string) string {
	return pathalg.ToLowerASCII(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
}

func (u *Upgrader) detectManagedPM(resolved, rawExe, normSlash, rawSlash string) (InstallChannel, bool) {
	if ch, ok := detectExplicitPMPath(normSlash); ok {
		return ch, true
	}
	if rawSlash != normSlash {
		if ch, ok := detectExplicitPMPath(rawSlash); ok {
			return ch, true
		}
	}
	return u.detectEnvPMPath(resolved, rawExe)
}

func detectExplicitPMPath(lowerSlash string) (InstallChannel, bool) {
	switch {
	case strings.Contains(lowerSlash, "/cellar/xops/"),
		strings.Contains(lowerSlash, "/homebrew/"),
		strings.Contains(lowerSlash, "/.linuxbrew/"):
		return ChannelHomebrew, true
	case strings.Contains(lowerSlash, "/scoop/apps/xops/"),
		strings.Contains(lowerSlash, "/scoop/shims/"):
		return ChannelScoop, true
	case strings.Contains(lowerSlash, "programdata/chocolatey/"):
		return ChannelChocolatey, true
	case strings.Contains(lowerSlash, "/winget/packages/"),
		strings.Contains(lowerSlash, "/winget/links/"):
		return ChannelWinget, true
	case strings.HasPrefix(lowerSlash, "/nix/store/"):
		return ChannelNix, true
	default:
		return ChannelUnspecified, false
	}
}

func (u *Upgrader) detectEnvPMPath(resolvedExe, rawExe string) (InstallChannel, bool) {
	if u.env == nil || u.goos != "windows" {
		return ChannelUnspecified, false
	}
	envChecks := [...]struct {
		envKey  string
		channel InstallChannel
	}{
		{"SCOOP", ChannelScoop},
		{"SCOOP_GLOBAL", ChannelScoop},
		{"ChocolateyInstall", ChannelChocolatey},
		{"CHOCOLATEYINSTALL", ChannelChocolatey},
	}
	for _, item := range envChecks {
		rootRaw, ok := u.env.LookupEnv(item.envKey)
		rootTrim := strings.TrimSpace(rootRaw)
		if !ok || !isAbsoluteEnvPath(rootTrim) {
			continue
		}
		if u.isExeUnderEnvRoot(resolvedExe, rawExe, rootTrim) {
			return item.channel, true
		}
	}
	return ChannelUnspecified, false
}

func (u *Upgrader) isExeUnderEnvRoot(resolvedExe, rawExe, rootRaw string) bool {
	if isUnderNonRootPrefix(resolvedExe, rootRaw, true) || isUnderNonRootPrefix(rawExe, rootRaw, true) {
		return true
	}
	if phys := u.resolvePathBestEffort(rootRaw); phys != "" && phys != rootRaw {
		return isUnderNonRootPrefix(resolvedExe, phys, true) || isUnderNonRootPrefix(rawExe, phys, true)
	}
	return false
}

func isAbsoluteEnvPath(raw string) bool {
	return filepath.IsAbs(raw) || strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") ||
		(len(raw) >= 3 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/'))
}

func isUnderNonRootPrefix(target, root string, foldCase bool) bool {
	nr := normalizeComparePath(root)
	if nr == "" || isBareDriveRoot(nr) {
		return false
	}
	return isPathUnderPrefix(target, nr, foldCase)
}

func isBareDriveRoot(norm string) bool {
	return len(norm) == 2 && norm[1] == ':'
}

func isUnixSystemBinPath(lowerSlash string) bool {
	return strings.HasPrefix(lowerSlash, "/usr/bin/") ||
		strings.HasPrefix(lowerSlash, "/bin/") ||
		strings.HasPrefix(lowerSlash, "/usr/sbin/") ||
		strings.HasPrefix(lowerSlash, "/sbin/")
}

func isFreeBSDLocalBinPath(lowerSlash string) bool {
	return strings.HasPrefix(lowerSlash, "/usr/local/bin/")
}

func (u *Upgrader) detectSystemLinuxChannel() InstallChannel {
	if u.sysRoot == "" {
		return ChannelUnknown
	}
	markerBytes, err := u.readSystemFile(filepath.Join(u.sysRoot, "usr", "share", "xops"), installChannelFileName, maxChannelMarkerBytes)
	if err == nil {
		if ch, ok := parseChannelMarker(string(markerBytes)); ok {
			return ch
		}
	}
	osRelBytes, err := u.readSystemOSRelease()
	if err == nil {
		if ch, ok := parseOSReleaseChannel(string(osRelBytes)); ok {
			return ch
		}
	}
	return ChannelUnknown
}

// readSystemOSRelease 遵循 os-release(5)：先物理路径解析 /etc/os-release（兼容 systemd 相对软链），失败再直读 /usr/lib/os-release。
func (u *Upgrader) readSystemOSRelease() ([]byte, error) {
	candidates := [...]string{
		filepath.Join(u.sysRoot, "etc", osReleaseFileName),
		filepath.Join(u.sysRoot, "usr", "lib", osReleaseFileName),
	}
	var lastErr error
	for _, candidate := range candidates {
		data, err := u.readSystemFileFollowingSymlink(candidate, maxOSReleaseBytes)
		if err == nil {
			return data, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (u *Upgrader) readSystemFileFollowingSymlink(fullPath string, maxBytes int64) ([]byte, error) {
	if phys := u.resolvePathBestEffort(fullPath); phys != "" {
		if data, err := u.readSystemFile(filepath.Dir(phys), filepath.Base(phys), maxBytes); err == nil {
			return data, nil
		}
	}
	return u.readSystemFile(filepath.Dir(fullPath), filepath.Base(fullPath), maxBytes)
}

func (u *Upgrader) readSystemFile(dirRaw, fileName string, maxBytes int64) ([]byte, error) {
	dir, err := pathalg.ParseLocalDir(dirRaw)
	if err != nil {
		return nil, err
	}
	dest, err := pathalg.ParseLocalRootedDestFor(fileName, ports.LocalPathFlavorOf(u.scopedFS))
	if err != nil {
		return nil, err
	}
	lim, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	var out []byte
	readErr := u.scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		data, rErr := root.ReadAllBounded(dest, lim)
		if rErr != nil {
			return rErr
		}
		out = data
		return nil
	})
	return out, readErr
}

func parseChannelMarker(raw string) (InstallChannel, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "apt":
		return ChannelAPT, true
	case "rpm":
		return ChannelRPM, true
	case "apk":
		return ChannelAPK, true
	case "aur":
		return ChannelAUR, true
	default:
		return ChannelUnspecified, false
	}
}

func parseOSReleaseChannel(content string) (InstallChannel, bool) {
	var idVal, idLikeVal string
	for line := range strings.SplitSeq(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		switch strings.TrimSpace(k) {
		case "ID":
			idVal = v
		case "ID_LIKE":
			idLikeVal = v
		}
	}
	if ch, ok := mapDistroTokensToChannel(idVal); ok {
		return ch, true
	}
	return mapDistroTokensToChannel(idLikeVal)
}

func mapDistroTokensToChannel(tokens string) (InstallChannel, bool) {
	for tok := range strings.FieldsSeq(tokens) {
		switch tok {
		case "debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian":
			return ChannelAPT, true
		case "alpine":
			return ChannelAPK, true
		case "arch", "manjaro", "endeavouros", "cachyos":
			return ChannelAUR, true
		case "fedora", "rhel", "rocky", "almalinux", "centos", "ol", "opensuse", "suse", "sles":
			return ChannelRPM, true
		}
	}
	return ChannelUnspecified, false
}

func (u *Upgrader) isUserScriptLocation(resolvedExe string) bool {
	foldCase := u.goos == "windows" || u.goos == "darwin"
	if u.homeDir.IsValid() {
		homeRaw := filepath.FromSlash(u.homeDir.String())
		if u.isUnderDirOrPhysical(resolvedExe, homeRaw, foldCase) {
			return true
		}
	}
	if u.goos == "windows" && u.env != nil {
		if localAppData, ok := u.env.LookupEnv("LOCALAPPDATA"); ok {
			if trimmed := strings.TrimSpace(localAppData); isAbsoluteEnvPath(trimmed) {
				if u.isUnderWindowsLocalPrograms(resolvedExe, trimmed) {
					return true
				}
			}
		}
	}
	return false
}

func (u *Upgrader) isUnderWindowsLocalPrograms(resolvedExe, localAppData string) bool {
	rawDir := normalizeComparePath(localAppData) + "/Programs/xops"
	if isPathUnderPrefix(resolvedExe, rawDir, true) {
		return true
	}
	if physLocal := u.resolvePathBestEffort(localAppData); physLocal != "" {
		physDir := normalizeComparePath(physLocal) + "/Programs/xops"
		if isPathUnderPrefix(resolvedExe, physDir, true) {
			return true
		}
	}
	return false
}

func (u *Upgrader) isUnderDirOrPhysical(target, dirRaw string, foldCase bool) bool {
	if isUnderNonRootPrefix(target, dirRaw, foldCase) {
		return true
	}
	if phys := u.resolvePathBestEffort(dirRaw); phys != "" && phys != dirRaw {
		return isUnderNonRootPrefix(target, phys, foldCase)
	}
	return false
}

func (u *Upgrader) resolvePathBestEffort(raw string) string {
	if phys, err := u.resolvePhysical(raw); err == nil && strings.TrimSpace(phys) != "" {
		return phys
	}
	return ""
}

func pathsMatch(a, b string, foldCase bool) bool {
	na := normalizeComparePath(a)
	nb := normalizeComparePath(b)
	if na == "" || nb == "" {
		return false
	}
	if foldCase {
		return pathalg.EqualFoldASCII(na, nb)
	}
	return na == nb
}

func isPathUnderPrefix(target, root string, foldCase bool) bool {
	nt := normalizeComparePath(target)
	nr := normalizeComparePath(root)
	if nt == "" || nr == "" {
		return false
	}
	if foldCase {
		nt = pathalg.ToLowerASCII(nt)
		nr = pathalg.ToLowerASCII(nr)
	}
	if nt == nr {
		return true
	}
	return strings.HasPrefix(nt, nr+"/")
}

func normalizeComparePath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	if s == "" {
		return ""
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(s)))
	return strings.TrimRight(cleaned, "/")
}
