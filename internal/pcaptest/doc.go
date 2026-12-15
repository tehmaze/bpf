// Package pcaptest reads classic libpcap capture files in tests.
//
// It understands both byte orders and the microsecond and nanosecond magic
// numbers, and rejects pcapng with a clear error. The cbpf and ebpf tests use
// it to feed captured packets to filters and programs.
package pcaptest
