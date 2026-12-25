package actor

import "math"

type ringQueue[T any] struct {
	buf   []T
	head  int
	count int
}

const (
	ringInitCap   = 8
	ringShrinkMin = 64
)

func (q *ringQueue[T]) push(v T) {
	if q.count == len(q.buf) {
		q.grow()
	}
	q.buf[tailIndex(q.head, q.count, len(q.buf))] = v
	q.count++
}

func (q *ringQueue[T]) pop() (T, bool) {
	var zero T
	if q.count == 0 {
		return zero, false
	}
	v := q.buf[q.head]
	q.buf[q.head] = zero
	q.head++
	if q.head == len(q.buf) {
		q.head = 0
	}
	q.count--
	if len(q.buf) > ringShrinkMin && q.count <= len(q.buf)/4 {
		q.resize(len(q.buf) / 2)
	}
	return v, true
}

func (q *ringQueue[T]) popAll(dst []T) []T {
	if q.count == 0 {
		clear(dst[:cap(dst)])
		return dst[:0]
	}
	var out []T
	if cap(dst) < q.count {
		clear(dst[:cap(dst)])
		out = make([]T, 0, q.count)
	} else {
		out = dst[:0]
	}
	out = q.appendOrdered(out)
	clear(out[len(out):cap(out)])
	clear(q.buf)
	q.head = 0
	q.count = 0
	if len(q.buf) > ringShrinkMin {
		q.buf = make([]T, ringShrinkMin)
	}
	return out
}

func (q *ringQueue[T]) appendOrdered(dst []T) []T {
	firstLen := min(q.count, len(q.buf)-q.head)
	dst = append(dst, q.buf[q.head:q.head+firstLen]...)
	if q.count > firstLen {
		dst = append(dst, q.buf[:q.count-firstLen]...)
	}
	return dst
}

func (q *ringQueue[T]) len() int {
	return q.count
}

func (q *ringQueue[T]) reset() {
	clear(q.buf)
	q.buf = nil
	q.head = 0
	q.count = 0
}

func (q *ringQueue[T]) grow() {
	q.growWithMax(math.MaxInt)
}

func (q *ringQueue[T]) growWithMax(maxCap int) {
	newCap, ok := nextRingCap(len(q.buf), maxCap)
	if !ok {
		panic("actor: ringQueue capacity overflow")
	}
	q.resize(newCap)
}

func nextRingCap(cur, maxCap int) (int, bool) {
	if cur < 0 || maxCap < ringInitCap || cur >= maxCap {
		return 0, false
	}
	if cur < ringInitCap {
		return ringInitCap, true
	}
	if cur <= maxCap/2 {
		return cur * 2, true
	}
	return maxCap, true
}

func tailIndex(head, count, capLen int) int {
	rem := capLen - head
	if count < rem {
		return head + count
	}
	return count - rem
}

func (q *ringQueue[T]) resize(newCap int) {
	next := make([]T, newCap)
	if q.count > 0 {
		firstLen := min(q.count, len(q.buf)-q.head)
		copy(next, q.buf[q.head:q.head+firstLen])
		if q.count > firstLen {
			copy(next[firstLen:], q.buf[:q.count-firstLen])
		}
		clear(q.buf)
	}
	q.buf = next
	q.head = 0
}
