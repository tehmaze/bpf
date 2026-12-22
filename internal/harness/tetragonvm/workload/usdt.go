package workload

// Probe is a USDT probe of the helper, for the note section that the build
// adds to it: Go has no way to write one from source.
type Probe struct {
	// Symbol is the function that holds the probe site.
	Symbol string

	// Provider and Name name the probe.
	Provider, Name string

	// Args describes where the arguments are, in the format of the note.
	Args string
}

const usdtProvider = "tvw"

// usdtSymbol is the symbol of an assembly function of this package.
func usdtSymbol(name string) string {
	return "github.com/tehmaze/bpf/internal/harness/tetragonvm/workload." + name + ".abi0"
}

// usdtArgs are the arguments of a probe site for a GOARCH value: a 4-byte
// variable in memory, a 4-byte and an 8-byte number, and the address of a
// string.
var usdtArgs = map[string]string{
	"amd64": "-4@(%rax) -4@%ebx -8@%rcx 8@%rdx",
	"arm64": "-4@[x0] -4@w1 -8@x2 8@x3",
}

// usdtUnknown has a second argument in no form that Tetragon knows, between two
// that it does.
var usdtUnknown = map[string]string{
	"amd64": "-4@%ebx 4@counter(%rip) -8@%rcx",
	"arm64": "-4@w1 4@counter -8@x2",
}

// usdtRegister has a second argument in a register that Tetragon does not know.
var usdtRegister = map[string]string{
	"amd64": "-4@%ebx 8@%xmm0 -8@%rcx",
	"arm64": "-4@w1 8@d0 -8@x2",
}

// Probes lists the USDT probes of a helper built for the GOARCH value arch.
func Probes(arch string) []Probe {
	args, ok := usdtArgs[arch]
	if !ok {
		return nil
	}

	return []Probe{
		{usdtSymbol("usdtMain"), usdtProvider, "main", args},
		{usdtSymbol("usdtOther"), usdtProvider, "other", args},
		{usdtSymbol("usdtTwice1"), usdtProvider, "twice", args},
		{usdtSymbol("usdtTwice2"), usdtProvider, "twice", args},
		{usdtSymbol("usdtMain"), usdtProvider, "unknown_form", usdtUnknown[arch]},
		{usdtSymbol("usdtMain"), usdtProvider, "unknown_register", usdtRegister[arch]},
		{usdtSymbol("usdtMain"), usdtProvider, "no_args", ""},
	}
}
