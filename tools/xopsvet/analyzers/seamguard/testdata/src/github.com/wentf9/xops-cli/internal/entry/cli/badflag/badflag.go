package badflag

import "flag"

func ParseBad() {
	flag.Parse()                         // want `seamguard\[SG-10a\]: .*internal/cliflag`
	_ = flag.NewFlagSet("xops", 0)       // want `seamguard\[SG-10a\]: .*internal/cliflag`
	_ = flag.String("host", "", "usage") // want `seamguard\[SG-10a\]: .*internal/cliflag`
}
