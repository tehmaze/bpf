package symbols

import (
	"slices"
	"testing"
)

func TestNames(t *testing.T) {
	tests := []struct {
		name string
		pick func(string) string
		in   string
		want []string
	}{
		{
			name: "filter functions with a module and duplicates",
			pick: filterFunction,
			in:   "vfs_read\n\nsecurity_file_open\nnf_hook_slow [nf_tables]\nvfs_read\n",
			want: []string{"nf_hook_slow", "security_file_open", "vfs_read"},
		},
		{
			name: "modules of filter functions",
			pick: filterModule,
			in:   "vfs_read\nnf_hook_slow [nf_tables]\nxfs_link [xfs]\nxfs_readlink\t[xfs]\nodd [xfs\nodd xfs]\n",
			want: []string{"nf_tables", "xfs"},
		},
		{
			name: "events",
			pick: event,
			in:   "sched:sched_process_exec\nraw_syscalls:sys_enter\n  \nsched:sched_process_exec\n",
			want: []string{"raw_syscalls:sys_enter", "sched:sched_process_exec"},
		},
		{
			name: "error injection, address first",
			pick: injectable,
			in:   "ffffffff81234560\t__x64_sys_openat\tERRNO\n0xffffffff81234570 do_unlinkat ERRNO\n",
			want: []string{"__x64_sys_openat", "do_unlinkat"},
		},
		{
			name: "error injection, name first",
			pick: injectable,
			in:   "__x64_sys_openat\ndo_unlinkat ERRNO\n",
			want: []string{"__x64_sys_openat", "do_unlinkat"},
		},
		{
			name: "error injection, short hex-looking name is a name",
			pick: injectable,
			in:   "deadbeef\nfeed ERRNO\n",
			want: []string{"deadbeef", "feed"},
		},
		{
			name: "blacklist, plain, offset and module",
			pick: blacklist,
			in: "ffffffff81000000-ffffffff81000050\tnative_sched_clock\n" +
				"ffffffff81000100-ffffffff81000180\tdo_int3+0x0/0x80\n" +
				"ffffffffc0001000-ffffffffc0001040\tmod_fn [mymod]\n" +
				"ffffffff81000200-ffffffff81000240\n" +
				"ffffffff81000000-ffffffff81000050\tnative_sched_clock\n",
			want: []string{"do_int3", "mod_fn", "native_sched_clock"},
		},
		{name: "empty", pick: filterFunction, in: "", want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := names([]byte(tc.in), tc.pick)
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
