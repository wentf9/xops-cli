package sftpshell

import (
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
)

// ParseLine 将单行交互 SFTP 命令按类 POSIX 引号与反斜杠转义规则切分为参数切片：
// 支持单引号 '...'、双引号 "..."、反斜杠转义及行内 # 注释；未闭合引号或悬空转义严格失败关闭返回 ErrSyntax。
func ParseLine(line string) ([]string, error) {
	return sftpparse.ParseLine(line, ErrSyntax)
}

func parseOctalPerm(raw string) (fs.FileMode, error) {
	return sftpparse.ParseOctalPerm(raw, ErrSyntax)
}

func parseTimestamp(raw string) (time.Time, error) {
	return sftpparse.ParseTimestamp(raw, ErrSyntax)
}
