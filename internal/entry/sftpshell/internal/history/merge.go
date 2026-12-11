package history

import "slices"

func MergeLines(diskLines, pending []string, maxLines int) []string {
	r := New(maxLines, diskLines)
	for _, raw := range pending {
		r.Add(raw)
	}
	return r.Lines()
}

func (r *Ring) QueuePending(raw string) bool {
	if r == nil {
		return false
	}
	clean, ok := normalizeEntry(raw)
	if !ok {
		return false
	}
	r.lines = appendDedupBounded(r.lines, clean, r.maxLines)
	r.pending = appendDedupBounded(r.pending, clean, r.maxLines)
	return true
}

func (r *Ring) Pending() []string {
	if r == nil || len(r.pending) == 0 {
		return nil
	}
	return slices.Clone(r.pending)
}

func (r *Ring) TakePending() []string {
	if r == nil || len(r.pending) == 0 {
		return nil
	}
	out := slices.Clone(r.pending)
	r.pending = nil
	return out
}

func (r *Ring) RequeuePending(failed []string) {
	if r == nil || len(failed) == 0 {
		return
	}
	r.pending = MergeLines(failed, r.pending, r.maxLines)
}

func (r *Ring) SyncFromDisk(diskMerged []string) {
	if r == nil {
		return
	}
	r.lines = MergeLines(diskMerged, r.pending, r.maxLines)
}
