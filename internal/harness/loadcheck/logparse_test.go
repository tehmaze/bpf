package loadcheck_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func TestParseLogSamples(t *testing.T) {
	logs, _ := filepath.Glob(repoPath("internal", "harness", "loadcheck", "testdata", "logs", "*", "*.log"))
	if len(logs) < 10 {
		t.Fatalf("only %d log samples", len(logs))
	}
	for _, f := range logs {
		t.Run(filepath.Base(filepath.Dir(f))+"/"+strings.TrimSuffix(filepath.Base(f), ".log"), func(t *testing.T) {
			log, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(strings.TrimSuffix(f, ".log") + ".want")
			if err != nil {
				t.Fatal(err)
			}
			var wantLines []string
			for _, l := range strings.Split(strings.TrimRight(string(want), "\n"), "\n") {
				if l == "" {
					continue
				}
				pc, msg, _ := strings.Cut(l, "\t")
				n, err := strconv.Atoi(pc)
				if err != nil {
					t.Fatalf("bad want line %q", l)
				}
				wantLines = append(wantLines, fmt.Sprintf("%d\t%s", n, msg))
			}
			var got []string
			for _, e := range loadcheck.ParseLog(string(log)) {
				got = append(got, fmt.Sprintf("%d\t%s", e.PC, e.Message))
			}
			if strings.Join(got, "\n") != strings.Join(wantLines, "\n") {
				t.Errorf("errors:\n got %q\nwant %q\nlog:\n%s", got, wantLines, log)
			}
		})
	}
}

func TestParseLogEdges(t *testing.T) {
	for _, in := range []string{"", "\n\n", "processed 0 insns (limit 1000000)\n", "garbage with no structure"} {
		errs := loadcheck.ParseLog(in)
		if in == "garbage with no structure" {
			if len(errs) != 1 || errs[0].PC != -1 {
				t.Errorf("ParseLog(%q) = %v", in, errs)
			}
			continue
		}
		if len(errs) != 0 {
			t.Errorf("ParseLog(%q) = %v", in, errs)
		}
	}
	// CRLF and a truncated final line (ENOSPC) do not break it.
	errs := loadcheck.ParseLog("0: (95) exit\r\nR0 !read_ok\r\nprocessed 1 ins")
	if len(errs) != 1 || errs[0].PC != 0 || errs[0].Message != "R0 !read_ok" {
		t.Errorf("CRLF: %v", errs)
	}
	if s := (loadcheck.LogError{PC: 3, Message: "x"}).String(); s != "insn 3: x" {
		t.Errorf("String() = %q", s)
	}
	if s := (loadcheck.LogError{PC: -1, Message: "x"}).String(); s != "x" {
		t.Errorf("String() = %q", s)
	}
}

func TestSlotIndex(t *testing.T) {
	prog := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.LdImm64(ebpf.R1, 1<<40), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	for slot, want := range map[int]int{0: 0, 1: 1, 3: 2, 4: 3} {
		if got, ok := loadcheck.SlotIndex(prog, slot); !ok || got != want {
			t.Errorf("SlotIndex(%d) = %d, %v; want %d", slot, got, ok, want)
		}
	}
	for _, slot := range []int{2, 5, -1, 99} {
		if got, ok := loadcheck.SlotIndex(prog, slot); ok {
			t.Errorf("SlotIndex(%d) = %d, true; want false", slot, got)
		}
	}
}

func TestRecord(t *testing.T) {
	var buf strings.Builder
	in := loadcheck.Record{Suite: "isa", Feature: "jmp32", Since: "5.1", Kernel: "5.0", Verdict: loadcheck.VerdictAbsent, Expected: loadcheck.VerdictAbsent}
	in.Compare()
	if in.Agree == nil || !*in.Agree {
		t.Fatalf("Agree = %v", in.Agree)
	}
	if err := loadcheck.WriteRecord(&buf, in); err != nil {
		t.Fatal(err)
	}
	bad := loadcheck.Record{Suite: "isa", Feature: "x", Verdict: loadcheck.VerdictPresent, Expected: loadcheck.VerdictAbsent}
	bad.Compare()
	if bad.Agree == nil || *bad.Agree {
		t.Fatalf("Agree = %v, want false", bad.Agree)
	}
	inc := loadcheck.Record{Verdict: loadcheck.VerdictInconclusive, Expected: loadcheck.VerdictAbsent}
	inc.Compare()
	if inc.Agree != nil {
		t.Errorf("an inconclusive record agrees or disagrees: %v", inc.Agree)
	}
	buf.WriteString("\n")
	_ = loadcheck.WriteRecord(&buf, bad)
	got, err := loadcheck.ReadRecords(strings.NewReader(buf.String()))
	if err != nil || len(got) != 2 || got[0].Feature != "jmp32" || got[1].Agree == nil || *got[1].Agree {
		t.Errorf("ReadRecords = %+v, %v", got, err)
	}
	if _, err := loadcheck.ReadRecords(strings.NewReader("{nope\n")); err == nil {
		t.Error("garbage was accepted")
	}
}

func TestProgTypeString(t *testing.T) {
	if s := loadcheck.ProgXDP.String(); s != "xdp" {
		t.Errorf("ProgXDP = %q", s)
	}
	if s := loadcheck.ProgType(99).String(); s != "Type(99)" {
		t.Errorf("ProgType(99) = %q", s)
	}
}
