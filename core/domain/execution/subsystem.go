package execution

const MaxSubsystemNameBytes = 128

func IsValidSubsystemName(name string) bool {
	if len(name) == 0 || len(name) > MaxSubsystemNameBytes {
		return false
	}
	for i := range len(name) {
		if name[i] < 0x21 || name[i] > 0x7e {
			return false
		}
	}
	return true
}
