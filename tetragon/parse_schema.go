package tetragon

import (
	"fmt"
	"slices"
	"strings"
)

// This file holds everything that differs between Tetragon releases: the
// field set of each object, the action and option names, and the version
// bound limits. Adding a release means adding a relMask bit, an entry in
// releaseMasks and the releases a field, action or option is part of.
//
// The field sets come from the generated CRDs (cilium.io_tracingpolicies.yaml
// of each release) and from the Go types in pkg/k8s/apis/cilium.io/v1alpha1.

// relMask is a set of releases.
type relMask uint8

const (
	relV180 relMask = 1 << iota
	relV171
	relV170

	relV17X = relV171 | relV170
	relAll  = relV180 | relV17X
)

// releaseMasks maps each supported release to its bit.
var releaseMasks = map[Release]relMask{
	"v1.8.0": relV180,
	"v1.7.1": relV171,
	"v1.7.0": relV170,
}

// releaseOf returns the release bit of r, or 0.
func releaseOf(r Release) relMask { return releaseMasks[r] }

// releasesIn lists the releases of m, newest first.
func releasesIn(m relMask) []Release {
	var rs []Release

	for _, r := range Releases {
		if releaseMasks[r]&m != 0 {
			rs = append(rs, r)
		}
	}

	return rs
}

// releaseRank is the position of r in Releases; lower is newer.
func releaseRank(r Release) int {
	i := slices.Index(Releases, r)
	if i < 0 {
		return len(Releases)
	}

	return i
}

// fieldDef is one field of an object and the releases that have it.
type fieldDef struct {
	name string
	in   relMask
}

// schema is the field set of one object kind.
type schema struct {
	// what names the object in messages, such as "selector".
	what   string
	fields []fieldDef
	byName map[string]relMask
}

func newSchema(what string, fields ...fieldDef) *schema {
	s := &schema{what: what, fields: fields, byName: make(map[string]relMask, len(fields))}

	for _, f := range fields {
		s.byName[f.name] = f.in
	}

	return s
}

// f declares a field present in every release.
func f(name string) fieldDef { return fieldDef{name, relAll} }

// since declares a field present in the releases of m only.
func since(m relMask, name string) fieldDef { return fieldDef{name, m} }

var (
	schemaEnvelope = newSchema("policy",
		f("apiVersion"), f("kind"), f("metadata"), f("spec"),
		// status is accepted and ignored; Tetragon does not fill it.
		f("status"),
	)

	schemaMetadata = newSchema("metadata",
		f("name"), f("generateName"), f("namespace"), f("selfLink"), f("uid"),
		f("resourceVersion"), f("generation"), f("creationTimestamp"),
		f("deletionTimestamp"), f("deletionGracePeriodSeconds"), f("labels"),
		f("annotations"), f("ownerReferences"), f("finalizers"), f("managedFields"),
	)

	schemaSpec = newSchema("spec",
		f("kprobes"), f("tracepoints"), f("loader"), f("uprobes"), f("lsmhooks"),
		f("usdts"), f("fentries"), f("podSelector"), f("containerSelector"),
		f("hostSelector"), f("lists"), f("enforcers"), f("options"),
		f("selectorsMacros"),
		since(relV180, "nodeSelector"),
		since(relV180, "state"),
	)

	schemaKprobe = newSchema("kprobe",
		f("call"), f("return"), f("syscall"), f("message"), f("args"), f("data"),
		f("returnArg"), f("returnArgAction"), f("selectors"), f("tags"), f("ignore"),
	)

	schemaTracepoint = newSchema("tracepoint",
		f("subsystem"), f("event"), f("message"), f("args"), f("selectors"),
		f("tags"), f("raw"),
	)

	schemaLSM = newSchema("lsmhook",
		f("hook"), f("message"), f("args"), f("selectors"), f("tags"),
	)

	schemaUprobe = newSchema("uprobe",
		f("path"), f("symbols"), f("offsets"), f("addrs"), f("refCtrOffsets"),
		f("message"), f("args"), f("data"), f("return"), f("returnArg"),
		f("selectors"), f("tags"), f("btfPath"),
		since(relV180, "binaryDigests"),
		since(relV180, "ignore"),
	)

	schemaUSDT = newSchema("usdt",
		f("path"), f("btfPath"), f("provider"), f("name"), f("message"),
		f("args"), f("selectors"), f("tags"),
	)

	schemaIgnore = newSchema("ignore", f("callNotFound"))

	schemaUprobeIgnore = newSchema("uprobe ignore", since(relV180, "digestVerificationFailure"))

	schemaArg = newSchema("argument",
		f("index"), f("type"), f("resolve"), f("sizeArgIndex"), f("returnCopy"),
		f("maxData"), f("label"), f("source"), f("btfType"),
		since(relV180|relV171, "btfTypeModule"),
		since(relV180, "sizeFromArgIndex"),
	)

	schemaSelector = newSchema("selector",
		f("matchPIDs"), f("matchArgs"), f("matchData"), f("matchActions"),
		f("matchReturnArgs"), f("matchReturnActions"), f("matchBinaries"),
		f("matchParentBinaries"), f("matchNamespaces"), f("matchNamespaceChanges"),
		f("matchCapabilities"), f("matchCapabilityChanges"), f("macros"),
		since(relV180, "label"),
		since(relV180, "matchCmdArgs"),
		since(relV180, "matchWorkloads"),
		since(relV180, "matchUserCallers"),
		since(relV180, "matchStates"),
		since(relV180, "matchCEL"),
	)

	schemaPID = newSchema("matchPIDs entry",
		f("operator"), f("values"), f("isNamespacePID"), f("followForks"),
	)

	schemaArgFilter = newSchema("argument filter",
		f("index"), f("args"), f("operator"), f("values"),
	)

	schemaBinary = newSchema("binary filter",
		f("operator"), f("values"), f("followChildren"),
	)

	schemaNamespace = newSchema("namespace filter",
		f("namespace"), f("operator"), f("values"),
	)

	schemaNamespaceChange = newSchema("namespace change filter",
		f("operator"), f("values"),
	)

	schemaCapability = newSchema("capability filter",
		f("type"), f("operator"), f("isNamespaceCapability"), f("values"),
	)

	schemaAction = newSchema("action",
		f("action"), f("argUrl"), f("argFqdn"), f("argError"), f("argSig"),
		f("argSock"), f("argIndex"), f("argValue"), f("argRegs"),
		f("rateLimit"), f("rateLimitScope"), f("kernelStackTrace"),
		f("userStackTrace"), f("imaHash"),
		since(relV17X, "argFd"),
		since(relV17X, "argName"),
		since(relV180, "argNewSymbol"),
		since(relV180, "argNewAddr"),
		since(relV180, "argNewOffset"),
		since(relV180, "sopath"),
		since(relV180, "state"),
	)

	schemaList = newSchema("list",
		f("name"), f("values"), f("type"), f("pattern"), f("validated"),
	)

	schemaOption = newSchema("option", f("name"), f("value"))

	schemaLabelSelector = newSchema("label selector",
		f("matchLabels"), f("matchExpressions"),
	)

	schemaLabelRequirement = newSchema("label requirement",
		f("key"), f("operator"), f("values"),
	)
)

// unknownFieldMessage explains why name is not a field of s in release rel:
// either no supported release has it, or only another one does.
func unknownFieldMessage(s *schema, name string, rel Release) string {
	in, ok := s.byName[name]
	if ok && in != 0 {
		others := releasesIn(in)
		if len(others) > 0 {
			other := others[0]
			if releaseRank(other) < releaseRank(rel) {
				return fmt.Sprintf("%s is new in %s and not part of %s", name, other, rel)
			}

			return fmt.Sprintf("%s was in %s and is not part of %s", name, other, rel)
		}
	}

	msg := fmt.Sprintf("unknown field %q in %s for Tetragon %s", name, s.what, rel)

	if near := closest(name, s.namesIn(releaseOf(rel))); near != "" {
		msg += fmt.Sprintf("; did you mean %q?", near)
	}

	return msg
}

// namesIn returns the field names of s in the releases of m.
func (s *schema) namesIn(m relMask) []string {
	var names []string

	for _, fd := range s.fields {
		if fd.in&m != 0 {
			names = append(names, fd.name)
		}
	}

	return names
}

// closest returns the candidate nearest to name when it is near enough to be
// a typo, or "".
func closest(name string, candidates []string) string {
	best, bestDist := "", 3

	for _, c := range candidates {
		d := nameDistance(strings.ToLower(name), strings.ToLower(c))
		if d < bestDist {
			best, bestDist = c, d
		}
	}

	return best
}

// nameDistance is the Levenshtein distance of a and b.
func nameDistance(a, b string) int {
	if a == b {
		return 0
	}

	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)

	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= len(a); i++ {
		cur[0] = i

		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}

			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}

		prev, cur = cur, prev
	}

	return prev[len(b)]
}

// actionDef describes one action: its canonical name, the releases that
// accept it and the releases that mark it deprecated.
type actionDef struct {
	name       ActionName
	in         relMask
	deprecated relMask
	note       string

	// crd is the spelling in the CRD enum when it differs from name.
	crd string
}

// actionDefs are the actions of the matchActions enum of each release
// (selectors/kernel.go actionTypeTable; the CRD enum has the same members).
// The keys of actionByLower are the lower-cased names, which is how Tetragon
// looks them up (ActionTypeFromString).
var actionDefs = []actionDef{
	{name: ActionPost, in: relAll},
	{name: ActionNoPost, in: relAll},
	{name: ActionSigkill, in: relAll},
	{name: ActionSignal, in: relAll},
	{name: ActionOverride, in: relAll},
	{name: ActionGetURL, in: relAll},
	{name: ActionDNSLookup, in: relAll},
	{name: ActionTrackSock, in: relAll},
	{name: ActionUntrackSock, in: relAll},
	{name: ActionNotifyEnforcer, in: relAll},
	{name: ActionCleanupEnforcerNotification, in: relAll},
	{name: ActionSet, in: relAll},
	{name: ActionUpdateState, in: relV180},
	// The fd actions were deprecated for removal in v1.5 and are gone from
	// v1.8.0.
	{name: ActionFollowFd, crd: "FollowFD", in: relV17X, deprecated: relV17X, note: "deprecated since v1.5 and removed in v1.8.0"},
	{name: ActionUnfollowFd, crd: "UnfollowFD", in: relV17X, deprecated: relV17X, note: "deprecated since v1.5 and removed in v1.8.0"},
	{name: ActionCopyFd, crd: "CopyFD", in: relV17X, deprecated: relV17X, note: "deprecated since v1.5 and removed in v1.8.0"},
}

var actionByLower = func() map[string]*actionDef {
	m := make(map[string]*actionDef, len(actionDefs))

	for i := range actionDefs {
		m[strings.ToLower(string(actionDefs[i].name))] = &actionDefs[i]
	}

	return m
}()

// actionSpellings lists the action names a release accepts, spelled as in its
// CRD.
func actionSpellings(rel Release) []string {
	var names []string

	for _, d := range actionDefs {
		if d.in&releaseOf(rel) != 0 {
			names = append(names, d.crdName())
		}
	}

	return names
}

// optionKind says how the value of a policy option is read.
type optionKind uint8

const (
	optBool optionKind = iota
	optPositive
	optHeap
	optOverrideMethod
	optPolicyMode
)

// optionDef is one policy option the sensors read
// (pkg/sensors/tracing/options.go, option/flags.go for the key names).
type optionDef struct {
	name string
	kind optionKind
	in   relMask
}

var optionDefs = []optionDef{
	{"disable-kprobe-multi", optBool, relAll},
	{"disable-uprobe-multi", optBool, relAll},
	{"override-method", optOverrideMethod, relAll},
	{"policy-mode", optPolicyMode, relAll},
	{"sleepable-preload-size", optPositive, relV180},
	{"sleepable-offload-size", optPositive, relV180},
	{"uprobe-heap-size", optHeap, relV180},
	{"fentry-heap-size", optHeap, relV180},
	{"lsm-heap-size", optHeap, relV180},
}

// releaseLimits are the numbers that changed between releases.
type releaseLimits struct {
	// pidValuesFatal makes more than four matchPIDs values an error; before
	// it the extra values were silently dropped (the CRD maxItems=4 and the
	// check in pidSelectorValue arrived with v1.8.0).
	pidValuesFatal bool

	// tracepointNamePattern is set when the CRD constrains subsystem and
	// event names.
	tracepointNamePattern bool

	// emptyPostfixFatal makes an empty Postfix value an error.
	emptyPostfixFatal bool

	// argValueBits is the width of the action argValue field.
	argValueBits int
}

var limitsByRelease = map[Release]releaseLimits{
	"v1.8.0": {pidValuesFatal: true, tracepointNamePattern: true, emptyPostfixFatal: true, argValueBits: 64},
	"v1.7.1": {argValueBits: 32},
	"v1.7.0": {argValueBits: 32},
}
