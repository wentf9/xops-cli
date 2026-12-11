package corecatalog

func Lookup(id string) string {
	if id == "" {
		return ""
	}
	n := len(coreIndexBlob) / 8
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if keyAt(mid) < id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < n && keyAt(lo) == id {
		return valAt(lo)
	}
	return ""
}

func AllKeys() []string {
	n := len(coreIndexBlob) / 8
	out := make([]string, n)
	start := 0
	for i := range n {
		end := readU32LE(i * 8)
		out[i] = coreKeysBlob[start:end]
		start = end
	}
	return out
}

func keyAt(i int) string {
	start := 0
	if i > 0 {
		start = readU32LE((i - 1) * 8)
	}
	return coreKeysBlob[start:readU32LE(i*8)]
}

func valAt(i int) string {
	start := 0
	if i > 0 {
		start = readU32LE((i-1)*8 + 4)
	}
	return coreValsBlob[start:readU32LE(i*8+4)]
}

func readU32LE(off int) int {
	return int(uint32(coreIndexBlob[off]) |
		uint32(coreIndexBlob[off+1])<<8 |
		uint32(coreIndexBlob[off+2])<<16 |
		uint32(coreIndexBlob[off+3])<<24)
}
