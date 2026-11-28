package osfsutil

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// MaxSymlinkHops 定义逐分量解析物理路径时允许展开的符号链接/重解析点最大跳数（对齐 POSIX SYMLOOP_MAX / Linux MAXSYMLINKS）。
const MaxSymlinkHops = 40

// PhysicalNodeProbe 描述单次无跟随路径节点探测的纯数据结论（供跨平台物理路径展开算法消费）。
type PhysicalNodeProbe struct {
	Exists     bool
	IsLink     bool
	LinkTarget string // 仅 IsLink == true 时有效
	Canonical  string // 仅 Exists && !IsLink 时可选返回平台规范路径（如 macOS firmlink / Windows GetFinalPathNameByHandle）
}

// PhysicalPathOps 封装物理路径解析算法所需的平台特性开关与无跟随探测回调（0 os、0 filepath 依赖）。
type PhysicalPathOps struct {
	IsWindows bool
	Probe     func(candidate string) (PhysicalNodeProbe, error)
}

// ValidateRawPhysicalPath 在调用 filepath.Abs 之前执行平台无关前置校验：
// 拒绝空路径、NUL 字节与 Windows 盘符相对路径（如 "C:foo"），避免 OS GetFullPathName 静默拼入驱动器工作目录。
func ValidateRawPhysicalPath(raw string, isWindows bool) error {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return ErrField(ports.ErrInvalidArgument, "path")
	}
	if isWindows && isDriveRelativeWinPath(StripWin32ExtendedPrefix(raw)) {
		return ErrField(ports.ErrInvalidArgument, "path")
	}
	return nil
}

// ResolveRawPhysicalPath 组合原始路径前置校验、abs 回调与 ResolvePhysicalPathWith 逐分量物理展开。
func ResolveRawPhysicalPath(raw string, absFn func(string) (string, error), ops PhysicalPathOps) (string, error) {
	if err := ValidateRawPhysicalPath(raw, ops.IsWindows); err != nil {
		return "", err
	}
	if absFn == nil {
		return "", ErrFieldNil(ports.ErrInvalidArgument, "abs")
	}
	abs, err := absFn(raw)
	if err != nil {
		return "", MapOSError(err)
	}
	return ResolvePhysicalPathWith(abs, ops)
}

// IsRawPathWithinRoot 对目标路径与根路径分别执行抗悬空软链物理展开，再按段边界判定包含关系。
func IsRawPathWithinRoot(targetPath, rootPath string, absFn func(string) (string, error), ops PhysicalPathOps, caseInsensitive bool) (bool, error) {
	physTarget, err := ResolveRawPhysicalPath(targetPath, absFn, ops)
	if err != nil {
		return false, err
	}
	physRoot, err := ResolveRawPhysicalPath(rootPath, absFn, ops)
	if err != nil {
		return false, err
	}
	return IsPhysicalPathContained(physTarget, physRoot, caseInsensitive), nil
}

// JoinAbsPhysicalRaw 在不执行词法 Clean 的前提下将原始路径归一为绝对路径（保留符号链接后的 "." / ".." 交由逐段展开处理）：
// 绝对路径（含 Windows 扩展/设备前缀 \\?\ / \??\ / \\.\、盘符根路径与 UNC 路径）原样返回；
// Windows 单分隔符根相对路径（如 \a\..\b）拼接至 cwd 卷前缀；其余相对路径直接以原生分隔符拼接至 cwd。
func JoinAbsPhysicalRaw(raw string, cwdFn func() (string, error), isWindows bool) (string, error) {
	if !isWindows {
		return joinAbsUnixRaw(raw, cwdFn)
	}
	return joinAbsWinRaw(raw, cwdFn)
}

func joinAbsUnixRaw(raw string, cwdFn func() (string, error)) (string, error) {
	if strings.HasPrefix(raw, "/") {
		return raw, nil
	}
	cwd, err := resolvePhysicalCWD(cwdFn)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(cwd, "/") {
		return cwd + raw, nil
	}
	return cwd + "/" + raw, nil
}

func joinAbsWinRaw(raw string, cwdFn func() (string, error)) (string, error) {
	if IsExtendedOrDeviceWindowsPath(raw) || isAbsWinPath(raw) {
		return raw, nil
	}
	cwd, err := resolvePhysicalCWD(cwdFn)
	if err != nil {
		return "", err
	}
	if len(raw) > 0 && IsWin32Sep(raw[0]) {
		vol := extractWinVolume(cwd)
		if vol == "" {
			return "", ErrField(ports.ErrInvalidArgument, "path")
		}
		return vol + raw, nil
	}
	if len(cwd) > 0 && IsWin32Sep(cwd[len(cwd)-1]) {
		return cwd + raw, nil
	}
	return cwd + `\` + raw, nil
}

func resolvePhysicalCWD(cwdFn func() (string, error)) (string, error) {
	if cwdFn == nil {
		return "", ErrFieldNil(ports.ErrInvalidArgument, "cwd")
	}
	cwd, err := cwdFn()
	if err != nil {
		return "", MapOSError(err)
	}
	return cwd, nil
}

func extractWinVolume(cwd string) string {
	p := StripWin32ExtendedPrefix(cwd)
	if len(p) >= 3 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && IsWin32Sep(p[2]) {
		return strings.ToUpper(p[:1]) + ":"
	}
	if len(p) >= 2 && IsWin32Sep(p[0]) && IsWin32Sep(p[1]) {
		parts := splitWinSegments(p[2:])
		if len(parts) >= 2 && parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".." {
			return `\\` + parts[0] + `\` + parts[1]
		}
	}
	return ""
}

// IsUnmappableWin32LinkTarget 报告剥离 \\?\ / \??\ 前缀并小写化后的 Windows 重解析目标
// 是否为空或无法词法映射的 NT 对象命名空间目标（Volume{GUID}、GLOBALROOT\、\Device\、Device\、\\.\ 等）。
func IsUnmappableWin32LinkTarget(raw string) bool {
	cleaned := StripWin32ExtendedPrefix(raw)
	if cleaned == "" {
		return true
	}
	norm := strings.ToLower(strings.ReplaceAll(cleaned, "/", `\`))
	return strings.HasPrefix(norm, "volume{") ||
		strings.HasPrefix(norm, `globalroot\`) || norm == "globalroot" ||
		strings.HasPrefix(norm, `\device\`) || norm == `\device` ||
		strings.HasPrefix(norm, `device\`) ||
		strings.HasPrefix(norm, `\\.\`)
}

// ResolvePhysicalPathWith 自根向叶逐分量推进并展开所有已存在及悬空符号链接/重解析点（上限 MaxSymlinkHops=40 跳），
// 维护 missingDepth 精确追踪悬空尾部与软链内 ".."，剥离 \\?\ / \??\ / \\?\UNC\ 前缀，
// 拒绝 NUL 字节与 Windows 盘符相对路径，彻底阻断悬空祖先软链绕过沙箱互斥防线。
func ResolvePhysicalPathWith(absPath string, ops PhysicalPathOps) (string, error) {
	if ops.Probe == nil {
		return "", ErrFieldNil(ports.ErrInvalidArgument, "probe")
	}
	root, queue, err := splitAbsPhysicalPath(absPath, ops.IsWindows)
	if err != nil {
		return "", err
	}
	st := physWalkState{root: root, queue: queue}
	if ops.IsWindows {
		if err := st.probeWindowsRoot(ops); err != nil {
			return "", err
		}
	}
	for len(st.queue) > 0 {
		seg := st.queue[0]
		st.queue = st.queue[1:]
		if err := st.advance(seg, ops); err != nil {
			return "", err
		}
	}
	return formatPhysicalPath(st.root, st.resolved, ops.IsWindows), nil
}

type physWalkState struct {
	root         string
	resolved     []string
	queue        []string
	hops         int
	missingDepth int
}

func (st *physWalkState) probeWindowsRoot(ops PhysicalPathOps) error {
	probe, err := ops.Probe(st.root)
	if err != nil {
		return err
	}
	if probe.IsLink {
		return st.applyLink(st.root, probe.LinkTarget, true)
	}
	if probe.Exists && probe.Canonical != "" {
		if cRoot, cSegs, cErr := splitAbsPhysicalPath(probe.Canonical, true); cErr == nil {
			st.root, st.resolved = cRoot, cSegs
		}
	}
	return nil
}

func (st *physWalkState) advance(seg string, ops PhysicalPathOps) error {
	if seg == "" || seg == "." {
		return nil
	}
	if seg == ".." {
		st.popParent()
		return nil
	}
	if st.missingDepth > 0 {
		st.resolved = append(st.resolved, seg)
		st.missingDepth++
		return nil
	}
	return st.probeSegment(seg, ops)
}

func (st *physWalkState) popParent() {
	if len(st.resolved) > 0 {
		st.resolved = st.resolved[:len(st.resolved)-1]
	}
	if st.missingDepth > 0 {
		st.missingDepth--
	}
}

func (st *physWalkState) probeSegment(seg string, ops PhysicalPathOps) error {
	cand := formatPhysicalPath(st.root, append(st.resolved[:len(st.resolved):len(st.resolved)], seg), ops.IsWindows)
	probe, err := ops.Probe(cand)
	if err != nil {
		return err
	}
	if probe.IsLink {
		return st.applyLink(cand, probe.LinkTarget, ops.IsWindows)
	}
	if !probe.Exists {
		st.resolved = append(st.resolved, seg)
		st.missingDepth = 1
		return nil
	}
	if probe.Canonical != "" {
		if cRoot, cSegs, cErr := splitAbsPhysicalPath(probe.Canonical, ops.IsWindows); cErr == nil {
			st.root, st.resolved = cRoot, cSegs
			return nil
		}
	}
	st.resolved = append(st.resolved, seg)
	return nil
}

func (st *physWalkState) applyLink(linkPath, rawTarget string, isWindows bool) error {
	st.hops++
	if st.hops > MaxSymlinkHops {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", linkPath))
	}
	nextRoot, nextResolved, nextQueue, err := expandLinkTarget(st.root, st.resolved, linkPath, rawTarget, st.queue, isWindows)
	if err != nil {
		return err
	}
	st.root, st.resolved, st.queue, st.missingDepth = nextRoot, nextResolved, nextQueue, 0
	return nil
}

func expandLinkTarget(
	root string,
	resolved []string,
	linkPath, rawTarget string,
	tail []string,
	isWindows bool,
) (string, []string, []string, error) {
	if rawTarget == "" || strings.IndexByte(rawTarget, 0) >= 0 {
		return "", nil, nil, domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", linkPath))
	}
	if !isWindows {
		if strings.HasPrefix(rawTarget, "/") {
			return "/", nil, prependSegments(splitUnixSegments(rawTarget[1:]), tail), nil
		}
		return root, resolved, prependSegments(splitUnixSegments(rawTarget), tail), nil
	}
	return expandWinLinkTarget(root, resolved, linkPath, rawTarget, tail)
}

func expandWinLinkTarget(
	root string,
	resolved []string,
	linkPath, rawTarget string,
	tail []string,
) (string, []string, []string, error) {
	target := StripWin32ExtendedPrefix(rawTarget)
	if IsUnmappableWin32LinkTarget(target) || isDriveRelativeWinPath(target) {
		return "", nil, nil, domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", linkPath))
	}
	if isAbsWinPath(target) {
		newRoot, segs, err := splitAbsPhysicalPath(target, true)
		if err != nil {
			return "", nil, nil, domi18n.WrapS(ports.ErrSymlinkRejected, err, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", linkPath))
		}
		return newRoot, nil, prependSegments(segs, tail), nil
	}
	if len(target) > 0 && IsWin32Sep(target[0]) {
		return root, nil, prependSegments(splitWinSegments(target[1:]), tail), nil
	}
	return root, resolved, prependSegments(splitWinSegments(target), tail), nil
}

// StripWin32ExtendedPrefix 剥离 Win32 扩展长路径及 NT 对象前缀（\\?\、\??\、\\?\UNC\、\??\UNC\）。
func StripWin32ExtendedPrefix(p string) string {
	for _, uncPfx := range [2]string{`\\?\UNC\`, `\??\UNC\`} {
		if len(p) >= len(uncPfx) && strings.EqualFold(p[:len(uncPfx)], uncPfx) {
			return `\\` + p[len(uncPfx):]
		}
	}
	if rest, ok := strings.CutPrefix(p, `\\?\`); ok {
		return rest
	}
	if rest, ok := strings.CutPrefix(p, `\??\`); ok {
		return rest
	}
	return p
}

// IsPhysicalPathContained 判定已规范物理路径 physTarget 是否等于或位于物理根目录 physRoot 内（严格段边界匹配）；
// 正确处理 "/"、"c:/" 及 UNC 根，并在 caseInsensitive == true（windows || darwin）时折叠大小写。
func IsPhysicalPathContained(physTarget, physRoot string, caseInsensitive bool) bool {
	target, okT := normalizeForContainment(physTarget, caseInsensitive)
	root, okR := normalizeForContainment(physRoot, caseInsensitive)
	if !okT || !okR {
		return false
	}
	if root == "/" {
		return strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//")
	}
	return target == root || strings.HasPrefix(target, root+"/")
}

func normalizeForContainment(raw string, caseInsensitive bool) (string, bool) {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	norm := strings.ReplaceAll(StripWin32ExtendedPrefix(raw), `\`, "/")
	for len(norm) > 1 && strings.HasSuffix(norm, "/") {
		norm = norm[:len(norm)-1]
	}
	if caseInsensitive {
		norm = strings.ToLower(norm)
	}
	return norm, norm != ""
}

func splitAbsPhysicalPath(raw string, isWindows bool) (string, []string, error) {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return "", nil, ErrField(ports.ErrInvalidArgument, "path")
	}
	if !isWindows {
		if !strings.HasPrefix(raw, "/") {
			return "", nil, ErrField(ports.ErrInvalidArgument, "path")
		}
		return "/", splitUnixSegments(raw[1:]), nil
	}
	return splitAbsWinPhysicalPath(raw)
}

func splitAbsWinPhysicalPath(raw string) (string, []string, error) {
	p := StripWin32ExtendedPrefix(raw)
	if isDriveRelativeWinPath(p) {
		return "", nil, ErrField(ports.ErrInvalidArgument, "path")
	}
	if len(p) >= 3 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && IsWin32Sep(p[2]) {
		return strings.ToUpper(p[:1]) + `:\`, splitWinSegments(p[3:]), nil
	}
	if len(p) >= 2 && IsWin32Sep(p[0]) && IsWin32Sep(p[1]) {
		parts := splitWinSegments(p[2:])
		if len(parts) < 2 || parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." {
			return "", nil, ErrField(ports.ErrInvalidArgument, "path")
		}
		return `\\` + parts[0] + `\` + parts[1], parts[2:], nil
	}
	return "", nil, ErrField(ports.ErrInvalidArgument, "path")
}

func formatPhysicalPath(root string, segs []string, isWindows bool) string {
	if len(segs) == 0 {
		return root
	}
	if !isWindows {
		return "/" + strings.Join(segs, "/")
	}
	joined := strings.Join(segs, `\`)
	if strings.HasSuffix(root, `\`) {
		return root + joined
	}
	return root + `\` + joined
}

func splitUnixSegments(rest string) []string {
	if rest == "" {
		return nil
	}
	raw := strings.Split(rest, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func splitWinSegments(rest string) []string {
	if rest == "" {
		return nil
	}
	return strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' })
}

func prependSegments(head, tail []string) []string {
	if len(head) == 0 {
		return tail
	}
	out := make([]string, 0, len(head)+len(tail))
	out = append(out, head...)
	out = append(out, tail...)
	return out
}
