package workload

import (
	"fmt"
	"runtime"
	"strconv"
)

// The functions of the USDT probe sites, in usdt_*.s. Each loads its arguments
// into the registers that Probes describes and passes the site.
func usdtMain(out *int32, n int32, m int64, s *byte)
func usdtOther(out *int32, n int32, m int64, s *byte)
func usdtTwice1(out *int32, n int32, m int64, s *byte)
func usdtTwice2(out *int32, n int32, m int64, s *byte)

// doUSDT passes a probe site and reports the variable that the first argument
// of the probe points to, which is 0 unless something wrote it.
func doUSDT(r *recorder, a []string) error {
	const form = "usdt main|other|twice <n> <m> <string>"

	if len(a) != 4 {
		return usage(form)
	}

	n, err := strconv.ParseInt(a[1], 10, 32)
	if err != nil {
		return usage(form+": n: %v", err)
	}

	m, err := strconv.ParseInt(a[2], 10, 64)
	if err != nil {
		return usage(form+": m: %v", err)
	}

	s, err := cstr(a[3])
	if err != nil {
		return err
	}

	out := new(int32)

	switch a[0] {
	case "main":
		usdtMain(out, int32(n), m, s)
	case "other":
		usdtOther(out, int32(n), m, s)
	case "twice":
		usdtTwice1(out, int32(n), m, s)
		usdtTwice2(out, int32(n), m, s)
	default:
		return usage(form)
	}

	runtime.KeepAlive(s)

	r.note = fmt.Sprintf("probe %s passed", a[0])
	r.record("usdt", int64(*out), 0)

	return nil
}
