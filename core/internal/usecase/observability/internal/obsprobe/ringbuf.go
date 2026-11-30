package obsprobe

// RingBuf 是固定容量的泛型环形队列，O(1) 覆盖最旧记录以防止长时运行内存无界增长；非并发安全，由调用方持锁保护。
type RingBuf[T any] struct {
	items           []T
	cap, head, size int
}

// NewRingBuf 构造容量为 capacity 的环形队列；capacity <= 0 时 Push 恒为空操作。
func NewRingBuf[T any](capacity int) RingBuf[T] {
	return RingBuf[T]{items: make([]T, capacity), cap: capacity}
}

// Push 追加一条记录，队列已满时覆盖最旧记录。
func (r *RingBuf[T]) Push(v T) {
	if r.cap <= 0 {
		return
	}
	if r.size < r.cap {
		r.items[(r.head+r.size)%r.cap], r.size = v, r.size+1
		return
	}
	r.items[r.head], r.head = v, (r.head+1)%r.cap
}

// Snapshot 按从旧到新顺序返回当前记录的独立副本；空队列返回 nil。
func (r *RingBuf[T]) Snapshot() []T {
	if r.size == 0 {
		return nil
	}
	out := make([]T, r.size)
	for i := range r.size {
		out[i] = r.items[(r.head+i)%r.cap]
	}
	return out
}
