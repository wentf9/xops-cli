package legacyvault

import (
	"log/slog"

	"github.com/wentf9/xops-cli/core/domain/secret"
)

type badLegacyHolder struct {
	Box *secret.SecretBox `json:"box"` // want "禁止 secret.SecretBox 进入 Event/Audit/Plan/Error/序列化结构体字段"
}

func okLegacyVaultUse(box *secret.SecretBox) error {
	return box.Use(func(plain []byte) error {
		_ = len(plain)
		return nil
	})
}

func badLegacyVaultRule1(box *secret.SecretBox) {
	slog.Any("k", box)           // want "禁止将 secret.SecretBox 传入日志汇点"
	_ = map[string]any{"k": box} // want "禁止将 secret.SecretBox 擦除为接口"
}
