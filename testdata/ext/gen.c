/* gen.c: compiles filter expressions with libpcap and writes tcpdump -dd
 * style programs.
 *
 * The handle is a LIVE one ("lo" for EN10MB, "any" for the cooked types),
 * not pcap_open_dead: on Linux libpcap only sets BPF_SPECIAL_VLAN_HANDLING
 * (and so emits SKF_AD_VLAN_TAG_PRESENT for "vlan") on a live capture
 * handle, which is what tcpdump -i <iface> -dd uses. Nothing is captured;
 * the handle is only activated and then compiled against.
 *
 * Usage: gen <outdir> <list-file>
 * list-file lines: name|dlt|expression   (dlt: EN10MB, LINUX_SLL, LINUX_SLL2)
 * Writes <outdir>/<name>.dd, .filter and .dlt. A filter that libpcap
 * rejects is reported on stderr and skipped (exit status stays 0).
 */
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int dlt_of(const char *s) {
	if (!strcmp(s, "EN10MB")) return DLT_EN10MB;
	if (!strcmp(s, "LINUX_SLL")) return DLT_LINUX_SLL;
	if (!strcmp(s, "LINUX_SLL2")) return DLT_LINUX_SLL2;
	return -1;
}

int main(int argc, char **argv) {
	if (argc != 3) { fprintf(stderr, "usage: gen outdir listfile\n"); return 2; }
	FILE *list = fopen(argv[2], "r");
	if (!list) { perror(argv[2]); return 2; }
	char line[1024];
	while (fgets(line, sizeof line, list)) {
		line[strcspn(line, "\n")] = 0;
		if (!line[0] || line[0] == '#') continue;
		char *name = line, *dlt = strchr(name, '|');
		if (!dlt) continue;
		*dlt++ = 0;
		char *expr = strchr(dlt, '|');
		if (!expr) continue;
		*expr++ = 0;
		int d = dlt_of(dlt);
		char errbuf[PCAP_ERRBUF_SIZE];
		pcap_t *p = pcap_create(d == DLT_EN10MB ? "lo" : "any", errbuf);
		if (p) {
			pcap_set_snaplen(p, 262144);
			if (pcap_activate(p) < 0) {
				fprintf(stderr, "ACTIVATE %s: %s\n", name, pcap_geterr(p));
				p = NULL;
			} else if (pcap_datalink(p) != d && pcap_set_datalink(p, d) < 0) {
				fprintf(stderr, "DLT %s: %s\n", name, pcap_geterr(p));
				p = NULL;
			}
		}
		struct bpf_program prog;
		if (!p || pcap_compile(p, &prog, expr, 1, PCAP_NETMASK_UNKNOWN) < 0) {
			fprintf(stderr, "REJECT %s (%s): %s\n", name, expr, p ? pcap_geterr(p) : "open");
			continue;
		}
		char path[512];
		FILE *f;
		snprintf(path, sizeof path, "%s/%s.dd", argv[1], name);
		f = fopen(path, "w");
		for (unsigned i = 0; i < prog.bf_len; i++)
			fprintf(f, "{ 0x%x, %d, %d, 0x%08x },\n", prog.bf_insns[i].code,
			        prog.bf_insns[i].jt, prog.bf_insns[i].jf, prog.bf_insns[i].k);
		fclose(f);
		snprintf(path, sizeof path, "%s/%s.filter", argv[1], name);
		f = fopen(path, "w"); fprintf(f, "%s\n", expr); fclose(f);
		snprintf(path, sizeof path, "%s/%s.dlt", argv[1], name);
		f = fopen(path, "w"); fprintf(f, "%s\n", dlt); fclose(f);
		pcap_freecode(&prog);
		pcap_close(p);
	}
	return 0;
}
