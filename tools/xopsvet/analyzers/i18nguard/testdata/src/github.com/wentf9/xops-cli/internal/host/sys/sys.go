package sys

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type sysStructErr struct{ msg string }

func (e *sysStructErr) Error() string { return e.msg }

// 非用户边界层：internal/host/sys 允许内部裸错误，但规则 1/3/4/5 仍全仓生效。
func checkHostSysFullRepo(e error) error {
	_ = &sysStructErr{msg: "ok"}
	_ = errors.Join(e, nil)
	_ = domi18n.NewMessage("sys.lit") // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = errors.New("raw sys")
	_ = fmt.Errorf("sys: %w", e)
	_ = "宿主系统层禁止中文" // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
