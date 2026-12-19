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
		"long s folds to s at the top level": {
			`{"defaultAction":"SCMP_ACT_KILL","ſyscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}`,
			`["ſyscalls"]: key is spelled "syscalls"`,
		},
		// No key of the schema contains a k, so U+212A KELVIN SIGN, which
		// folds to k, has nothing to be mistaken for.
		"object nested in an arg": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":2,"value":0,"op":"SCMP_CMP_EQ","extra":{"x":[1,{"y":2}]}}]}]}`,
			"syscalls[0].args[0].extra: unknown key",
		},
		"odd key quoted": {
			`{"defaultAction":"SCMP_ACT_KILL","a.b":1}`,
			`["a.b"]: unknown key`,
		},
		"unknown key after a nested value": {
			`{"defaultAction":"SCMP_ACT_KILL","flags":["SECCOMP_FILTER_FLAG_LOG"],"syscalls":[{` + allowOpen + `,"args":[]}],"comment":"x"}`,
			"comment: unknown key",
		},
		"null names": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":null,"action":"SCMP_ACT_ALLOW"}]}`,
			"syscalls[0].names: want an array, got null",
		},
		"null args": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":null}]}`,
			"syscalls[0].args: want an array, got null",
		},
		"null syscalls":      {`{"defaultAction":"SCMP_ACT_KILL","syscalls":null}`, "syscalls: want an array, got null"},
		"null architectures": {`{"defaultAction":"SCMP_ACT_KILL","architectures":null}`, "architectures: want an array, got null"},
		"null value": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":2,"value":null,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].value: want a non-negative integer, got null",
		},
		"null name": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read",null],"action":"SCMP_ACT_ALLOW"}]}`,
			"syscalls[0].names[1]: want a string, got null",
		},
		"null top level": {`null`, "top level: want an object, got null"},
		"index as string": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":"1","value":0,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].index: want a non-negative integer, got a string",
		},
		"value as string": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1,"value":"3","op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].value: want a non-negative integer, got a string",
		},
		"errnoRet as string": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","errnoRet":"1"}]}`,
			"syscalls[0].errnoRet: want a non-negative integer, got a string",
		},
		"action as number": {`{"defaultAction":0}`, "defaultAction: want a string, got a number"},
		"bool flag":        {`{"defaultAction":"SCMP_ACT_KILL","flags":[true]}`, "flags[0]: want a string, got a boolean"},
		"negative value": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1,"value":-1,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].value: want a non-negative integer, got -1",
		},
		"negative zero index": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":-0,"value":1,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].index: want a non-negative integer, got -0",
		},
		"fractional valueTwo": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1,"value":1,"valueTwo":0.5,"op":"SCMP_CMP_MASKED_EQ"}]}]}`,
			"syscalls[0].args[0].valueTwo: want a non-negative integer, got 0.5",
		},
		"exponent index": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1e0,"value":1,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].index: want a non-negative integer, got 1e0",
		},
		"value above 2^64-1": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1,"value":18446744073709551616,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].value: 18446744073709551616 is out of range 0..18446744073709551615",
		},
		"valueTwo above 2^64-1": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":1,"value":1,"valueTwo":99999999999999999999999,"op":"SCMP_CMP_MASKED_EQ"}]}]}`,
			"syscalls[0].args[0].valueTwo: 99999999999999999999999 is out of range",
		},
		"index above 5": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":6,"value":1,"op":"SCMP_CMP_EQ"}]}]}`,
			"syscalls[0].args[0].index: 6 is out of range 0..5",
		},
		"errnoRet above 65535": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","errnoRet":65536}]}`,
			"syscalls[0].errnoRet: 65536 is out of range 0..65535",
		},
		"defaultErrnoRet above 65535": {`{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":70000}`, "defaultErrnoRet: 70000 is out of range 0..65535"},
		"negative errnoRet": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","errnoRet":-1}]}`,
			"syscalls[0].errnoRet: want a non-negative integer, got -1",
		},
		"empty names": {
			`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":[],"action":"SCMP_ACT_ALLOW"}]}`,
			"syscalls[0].names: empty array",
		},
		"truncated": {`{"defaultAction":"SCMP_ACT_KILL","syscalls":[`, "unexpected end of JSON input"},
		"empty":     {``, "unexpected end of JSON input"},
		"syntax":    {`{"defaultAction" 1}`, "invalid character"},
		// ParseOCI's own checks still apply.
		"no action":     {`{}`, "missing action"},
		"unknown op":    {`{"defaultAction":"SCMP_ACT_KILL","syscalls":[{` + allowOpen + `,"args":[{"index":0,"op":"SCMP_CMP_XX"}]}]}`, "unknown comparison operator"},
		"wrong type":    {`{"defaultAction":"SCMP_ACT_KILL","syscalls":{"names":["read"]}}`, "syscalls: want an array, got an object"},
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
