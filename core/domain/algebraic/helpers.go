package algebraic

// Zero 返回类型 T 的零值，用于在包外受 opaque 约束类型的错误返回路径替代复合字面量。
func Zero[T any]() (z T) { return z }

// OrZero 在 ok 为 true 时返回 v，否则返回 T 的零值。
func OrZero[T any](ok bool, v T) T {
	if ok {
		return v
	}
	return Zero[T]()
}
