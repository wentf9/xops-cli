package main

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type badCmdMigrateErr struct{ msg string } // want "自定义错误类型 badCmdMigrateErr 必须在匹配的接收者方法集上实现 LocalizableView"

func (e *badCmdMigrateErr) Error() string { return e.msg }

func checkCmdMigrateBoundary(e error) error {
	_ = i18n.E(i18n.KeyRoot)
	_ = &badCmdMigrateErr{msg: "bad"}
	_ = domi18n.NewMessage("migrate.cmd.lit") // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = errors.New("migrate cmd raw")         // want "禁止引用 errors.New"
	_ = fmt.Errorf("migrate cmd: %w", e)      // want "禁止引用 fmt.Errorf"
	_ = "迁移命令中文"                              // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
