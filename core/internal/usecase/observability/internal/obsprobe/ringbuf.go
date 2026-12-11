package obsprobe

type RingBuf[T any] struct {
	items           []T
	cap, head, size int
}

func NewRingBuf[T any](capacity int) RingBuf[T] {
	return RingBuf[T]{items: make([]T, capacity), cap: capacity}
}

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
