package seccomp

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseOCIStrictRejects(t *testing.T) {
	const allowOpen = `"names":["openat"],"action":"SCMP_ACT_ALLOW"`
	for name, tc := range map[string]struct {
		doc, want string
	}{
		"unknown top-level key": {
			`{"defaultAction":"SCMP_ACT_KILL","somethingNew":1}`,
			"somethingNew: unknown key",
		},
		"SPO baseProfileName": {
			`{"baseProfileName":"web","defaultAction":"SCMP_ACT_KILL"}`,
			"baseProfileName: unknown key",
		},
		"args typo agrs": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"agrs":[{"index":2,"value":0,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].agrs: unknown key",
		},
		"value typo valeu": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"},{"names":["write"],"action":"SCMP_ACT_ALLOW"},{"names":["close"],"action":"SCMP_ACT_ALLOW"},` +
				`{` + allowOpen + `,"args":[{"index":2,"valeu":1,"op":"SCMP_CMP_MASKED_EQ"}]}]}`,
			"syscalls[3].args[0].valeu: unknown key",
		},
		"duplicate action": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","action":"SCMP_ACT_ALLOW"}]}`,
			"syscalls[0].action: duplicate key",
		},
		"duplicate top-level key": {
			`{"defaultAction":"SCMP_ACT_KILL","defaultAction":"SCMP_ACT_ALLOW"}`,
			"defaultAction: duplicate key",
		},
		"Args instead of args": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"Args":[{"index":2,"value":0,"op":"SCMP_CMP_EQ"}]}]}`,
			`syscalls[0].Args: key is spelled "args"`,
		},
		"case of a nested key": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":2,"value":0,"OP":"SCMP_CMP_EQ"}]}]}`,
			`syscalls[0].args[0].OP: key is spelled "op"`,
		},
		"long s folds to s": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"nameſ":["read"],"action":"SCMP_ACT_ALLOW"}]}`,
			`syscalls[0]["nameſ"]: key is spelled "names"`,
		},
		"object nested in an arg": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":2,"value":0,"op":"SCMP_CMP_EQ","extra":{"x":[1,{"y":2}]}}]}]}`,
			"syscalls[0].args[0].extra: unknown key",
		},
		"odd key quoted": {
			`{"defaultAction":"SCMP_ACT_KILL","a.b":1}`,
			`["a.b"]: unknown key`,
		},
		"unknown key after a nested value": {
			`{"defaultAction":"SCMP_ACT_KILL","flags":[["x"],{"y":1}],"architectures":["SCMP_ARCH_X86_64"],"comment":"x"}`,
			"comment: unknown key",
		},
		"truncated": {`{"defaultAction":"SCMP_ACT_KILL","syscalls":[`, "unexpected end of JSON input"},
		"empty":     {``, "unexpected end of JSON input"},
		"syntax":    {`{"defaultAction" 1}`, "invalid character"},
		// ParseOCI's own checks still apply.
		"no action":     {`{}`, "missing action"},
		"unknown op":    {`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":0,"op":"SCMP_CMP_XX"}]}]}`, "unknown comparison operator"},
		"wrong type":    {`{"defaultAction":"SCMP_ACT_KILL","syscalls":{"names":["read"]}}`, "cannot unmarshal"},
		"trailing data": {`{"defaultAction":"SCMP_ACT_KILL"} {}`, "invalid character"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseOCIStrict([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestParseOCIStrictLenientDiffers checks that the documents strict mode
// rejects are ones ParseOCI accepts with a different meaning.
func TestParseOCIStrictLenientDiffers(t *testing.T) {
	doc := []byte(`{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["openat"],"action":"SCMP_ACT_ALLOW","agrs":[{"index":2,"value":0,"op":"SCMP_CMP_EQ"}]}]}`)
	p, err := ParseOCI(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || len(p.Rules[0].Conds) != 0 {
		t.Fatalf("ParseOCI rules = %+v, want one unconditional rule", p.Rules)
	}
	if _, err := ParseOCIStrict(doc); err == nil {
		t.Fatal("ParseOCIStrict accepted agrs")
	}
}

// TestParseOCIStrictCorpus parses every OCI profile in testdata both ways.
// The SPO profiles that carry baseProfileName are not plain LinuxSeccomp
// objects, and strict mode says so.
func TestParseOCIStrictCorpus(t *testing.T) {
	var files []string
	for _, g := range []string{"testdata/*/*.oci.json", "../policy/testdata/*/*.oci.json"} {
		m, err := filepath.Glob(g)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 50 {
		t.Fatalf("found only %d OCI profiles", len(files))
	}
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			lenient, lerr := ParseOCI(data)
			strict, serr := ParseOCIStrict(data)
			if strings.Contains(string(data), `"baseProfileName"`) {
				if serr == nil || !strings.Contains(serr.Error(), "baseProfileName: unknown key") {
					t.Fatalf("strict err = %v, want baseProfileName rejected", serr)
				}
				return
			}
			if (lerr == nil) != (serr == nil) || lerr != nil && lerr.Error() != serr.Error() {
				t.Fatalf("ParseOCI err = %v, ParseOCIStrict err = %v", lerr, serr)
			}
			if !reflect.DeepEqual(lenient, strict) {
				t.Fatalf("policies differ:\n%+v\n%+v", lenient, strict)
			}
		})
	}
}

// FuzzParseOCIStrict checks that whatever strict mode accepts, ParseOCI
// accepts with the same policy.
func FuzzParseOCIStrict(f *testing.F) {
	f.Add([]byte(`{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"valueTwo":0,"op":"SCMP_CMP_EQ"}]}]}`))
	f.Add([]byte(`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","Args":[]}]}`))
	f.Add([]byte(`{"flags":[[[{}]]],"defaultAction":"SCMP_ACT_LOG"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		strict, err := ParseOCIStrict(data)
		if err != nil {
			return
		}
		lenient, err := ParseOCI(data)
		if err != nil {
			t.Fatalf("strict accepted, ParseOCI: %v", err)
		}
		if !reflect.DeepEqual(strict, lenient) {
			t.Fatalf("policies differ:\n%+v\n%+v", strict, lenient)
		}
	})
}
