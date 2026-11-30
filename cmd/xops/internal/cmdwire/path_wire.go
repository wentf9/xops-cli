package cmdwire

import (
	"path"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ResolveAuditLocation 解析受控审计日志的根目录与相对落盘文件名，严禁裸 homeDir 作为审计根。
func ResolveAuditLocation(
	stateDir, homeDir pathalg.LocalDir,
	pol *store.PolicyConfigDTO,
) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	if pol == nil || pol.Guardrail == nil || strings.TrimSpace(pol.Guardrail.AuditLog) == "" {
		return stateDir, algebraic.None[pathalg.LocalRootedDest](), nil
	}
	raw := ExpandTildePrefix(strings.TrimSpace(pol.Guardrail.AuditLog), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(raw); err == nil {
		return stateDir, algebraic.Some(rel), nil
	}
	if relUnderState, inside := stripAuditStatePrefix(raw, stateDir); inside {
		relDest, err := pathalg.ParseLocalRootedDest(relUnderState)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", "policy.guardrail.audit_log"), i18n.BoundStr("path", raw))
		}
		return stateDir, algebraic.Some(relDest), nil
	}
	rootDir, fileOpt, err := SplitAbsoluteAuditLocation(raw)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), err
	}
	if rootDir.Equal(homeDir) {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.E(i18n.KeyCmdAuditLogInHomeDir, i18n.BoundStr("path", pol.Guardrail.AuditLog))
	}
	return rootDir, fileOpt, nil
}

func stripAuditStatePrefix(raw string, stateDir pathalg.LocalDir) (string, bool) {
	normRaw := path.Clean(strings.ReplaceAll(raw, `\`, "/"))
	normState := strings.TrimRight(path.Clean(strings.ReplaceAll(stateDir.String(), `\`, "/")), "/")
	if normState == "" {
		return "", false
	}
	cmpRaw, cmpState := foldWindowsDrivePrefix(normRaw), foldWindowsDrivePrefix(normState)
	if !strings.HasPrefix(cmpRaw, cmpState+"/") {
		return "", false
	}
	rel := normRaw[len(normState)+1:]
	if rel == "" {
		return "", false
	}
	return rel, true
}

func foldWindowsDrivePrefix(p string) string {
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'A' && p[0] <= 'Z' {
		return strings.ToLower(p[:1]) + p[1:]
	}
	return p
}

// SplitAbsoluteAuditLocation 将绝对审计日志路径拆分为父目录与相对文件名。
func SplitAbsoluteAuditLocation(raw string) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == "/" || basePart == "" {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.E(i18n.KeyCmdInvalidDirPath, i18n.Str("target", "policy.guardrail.audit_log"), i18n.BoundStr("path", raw))
	}
	if len(dirPart) == 2 && dirPart[1] == ':' {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDir(dirPart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogDir)), i18n.BoundStr("path", raw))
	}
	fileDest, err := pathalg.ParseLocalRootedDest(basePart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogFile)), i18n.BoundStr("path", raw))
	}
	return rootDir, algebraic.Some(fileDest), nil
}

// ExpandTildePrefix 将 "~/..." 或 "~\..." 展开为 homeDir 下的规范正斜杠路径。
func ExpandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir.String(), `/\`) + "/" + raw[2:]
	}
	return raw
}

// JoinRootedDestDir 将多段相对 LocalRootedDest 逐分量安全拼接至 base 目录。
func JoinRootedDestDir(base pathalg.LocalDir, rel pathalg.LocalRootedDest) (pathalg.LocalDir, error) {
	cur := base
	for comp := range strings.SplitSeq(rel.String(), "/") {
		if comp == "" {
			continue
		}
		var err error
		cur, err = cur.JoinComponent(comp)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), err
		}
	}
	return cur, nil
}

// ResolveLocalDirPath 将配置中的目录路径展开 "~/" 前缀并归一化为 pathalg.LocalDir；
// 相对 LocalRootedDest 锚定于 stateDir（~/.xops），绝对路径直接解析。
func ResolveLocalDirPath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	expanded := ExpandTildePrefix(strings.TrimSpace(raw), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return JoinRootedDestDir(stateDir, rel)
	}
	return pathalg.ParseLocalDir(expanded)
}

// SplitScopedFilePath 将本地文件路径拆解为 (parentDir, fileName)，供 ScopedRootFS 无 OperatorReadFS 读取。
func SplitScopedFilePath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	expanded := ExpandTildePrefix(trimmed, homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return stateDir, rel, nil
	}
	return SplitAbsoluteFilePath(expanded)
}

// SplitAbsoluteFilePath 将绝对本地文件路径拆解为父目录与相对文件名。
func SplitAbsoluteFilePath(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == "/" || basePart == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	if len(dirPart) == 2 && dirPart[1] == ':' {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDir(dirPart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	fileDest, err := pathalg.ParseLocalRootedDest(basePart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return rootDir, fileDest, nil
}

// JoinLocalDirDestString 将 LocalDir 与 LocalRootedDest 格式化为统一字符串路径。
func JoinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}
