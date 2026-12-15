package features

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestProfileIndexErrors(t *testing.T) {
	file := func(name string, aliases ...string) *fstest.MapFile {
		al := `[]`
		if len(aliases) > 0 {
			al = `["` + strings.Join(aliases, `","`) + `"]`
		}
		return &fstest.MapFile{Data: []byte(`{"name":"` + name + `","aliases":` + al + `}`)}
	}
	for name, tc := range map[string]struct {
		fsys fstest.MapFS
		want string
	}{
		"no directory":    {fstest.MapFS{}, "profiles"},
		"bad JSON":        {fstest.MapFS{"profiles/a.json": {Data: []byte("{")}}, "profiles/a.json"},
		"name and file":   {fstest.MapFS{"profiles/a.json": file("b")}, "does not match the file"},
		"no name":         {fstest.MapFS{"profiles/a.json": {Data: []byte("{}")}}, "does not match the file"},
		"alias twice":     {fstest.MapFS{"profiles/a.json": file("a", "x"), "profiles/b.json": file("b", "x")}, `"x" of profiles/b.json is also used`},
		"alias is a name": {fstest.MapFS{"profiles/a.json": file("a", "b"), "profiles/b.json": file("b")}, `"b" of profiles/b.json is also used`},
	} {
		t.Run(name, func(t *testing.T) {
			var ix profileIndex
			err := ix.build(tc.fsys)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one with %q", err, tc.want)
			}
		})
	}

	// Files that are not profiles are ignored.
	var ix profileIndex
	if err := ix.build(fstest.MapFS{"profiles/a.json": file("a", "x"), "profiles/README.md": {Data: []byte("x")}, "profiles/sub/b.json": file("b")}); err != nil {
		t.Fatal(err)
	}
	if len(ix.infos) != 1 || ix.files["x"] != "profiles/a.json" {
		t.Errorf("index: %+v %v", ix.infos, ix.files)
	}
}
