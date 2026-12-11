package pathalg

// LocalPathFlavor selects target FS validation rules; default entrypoints use strictest LocalPathFlavorWindows, while POSIX hosts opt into LocalPathFlavorPOSIX.
//
//xops:opaque
//xops:failclosed
type LocalPathFlavor uint8

const (
	LocalPathFlavorInvalid LocalPathFlavor = iota
	LocalPathFlavorWindows
	LocalPathFlavorPOSIX
)

func (f LocalPathFlavor) IsValid() bool {
	return f == LocalPathFlavorWindows || f == LocalPathFlavorPOSIX
}

func (f LocalPathFlavor) IsZero() bool { return f == LocalPathFlavorInvalid }

func (f LocalPathFlavor) String() string {
	switch f {
	case LocalPathFlavorWindows:
		return "windows"
	case LocalPathFlavorPOSIX:
		return "posix"
	default:
		return "invalid"
	}
}
