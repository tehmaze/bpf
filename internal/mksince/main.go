package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

// testdata is the directory of the intermediate tables, relative to the
// directory the command runs in (internal/since).
const testdata = "testdata"

func main() {
	log.SetFlags(0)
	log.SetPrefix("mksince: ")
	if len(os.Args) > 1 && os.Args[1] == "derive" {
		fs := flag.NewFlagSet("derive", flag.ExitOnError)
		cache := fs.String("cache", "", "directory populated by gen.sh")
		_ = fs.Parse(os.Args[2:])
		if *cache == "" {
			log.Fatal("derive: -cache is required")
		}
		if err := derive(*cache, testdata); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "newtags" {
		// newtags reads "git ls-remote --tags" output of the Linux tree on
		// standard input and prints the releases after the last tag of
		// testdata/tags.txt, oldest first, one per line.
		if err := useTags(testdata); err != nil {
			log.Fatal(err)
		}
		ts, err := newTags(os.Stdin, tags())
		if err != nil {
			log.Fatal(err)
		}
		for _, t := range ts {
			fmt.Println(t)
		}
		return
	}
	if len(os.Args) > 1 {
		log.Fatalf("unknown command %q (want derive, newtags, or no argument to generate)", os.Args[1])
	}
	if err := generate(testdata, "."); err != nil {
		log.Fatal(err)
	}
}

// version is a kernel release.
type version struct{ major, minor int }

func parseVersion(s string) (version, error) {
	a, b, ok := strings.Cut(strings.TrimPrefix(s, "v"), ".")
	if !ok {
		return version{}, fmt.Errorf("bad version %q", s)
	}
	ma, err1 := strconv.Atoi(a)
	mi, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil {
		return version{}, fmt.Errorf("bad version %q", s)
	}
	return version{ma, mi}, nil
}

func (v version) String() string { return fmt.Sprintf("%d.%d", v.major, v.minor) }

// less reports whether v is older than w.
func (v version) less(w version) bool {
	return v.major < w.major || (v.major == w.major && v.minor < w.minor)
}

// floor is the oldest kernel the tables cover.
var floor = version{4, 19}
