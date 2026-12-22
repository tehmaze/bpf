package tetragon

//go:generate go test -run TestSchemaGolden -update .

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// kv is one member of an ordered JSON object.
type kv struct {
	key string
	val any
}

// omap is a JSON object that keeps the order its members were added in, so
// the generated schema is the same on every run.
type omap []kv

func (m omap) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer

	b.WriteByte('{')

	for i, e := range m {
		if i > 0 {
			b.WriteByte(',')
		}

		k, err := json.Marshal(e.key)
		if err != nil {
			return nil, err
		}

		v, err := marshalNoEscape(e.val)
		if err != nil {
			return nil, err
		}

		b.Write(k)
		b.WriteByte(':')
		b.Write(bytes.TrimSuffix(v, []byte("\n")))
	}

	b.WriteByte('}')

	return b.Bytes(), nil
}

// marshalNoEscape encodes v without HTML escaping, which would turn the
// characters of a pattern into \u escapes.
func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// schemaID is the base of the $id of the generated schemas.
const schemaID = "https://bpf.maze.io/schema/tracingpolicy."

// schemaRef points at a definition of the schema.
func schemaRef(def string) omap { return omap{{"$ref", "#/$defs/" + def}} }

// schemaNullable allows a null next to s: the parser treats a null field as
// absent.
func schemaNullable(s omap) omap {
	return omap{{"anyOf", []any{s, omap{{"type", "null"}}}}}
}

// arrayOf is an array (or null) of the definition def.
func arrayOf(def string) omap {
	return omap{{"type", []string{"array", "null"}}, {"items", schemaRef(def)}}
}

// schemaOf is an object definition: a closed set of properties.
func schemaOf(title string, names []string, props map[string]any) omap {
	p := make(omap, 0, len(names))

	for _, n := range names {
		v, ok := props[n]
		if !ok {
			v = omap{}
		}

		p = append(p, kv{n, v})
	}

	return omap{
		{"title", title},
		{"type", "object"},
		{"additionalProperties", false},
		{"properties", p},
	}
}

// with returns s with a member added after the existing ones.
func (m omap) with(key string, val any) omap { return append(m[:len(m):len(m)], kv{key, val}) }

// buildSchema returns the JSON Schema of the TracingPolicy files of rel.
//
// The schema is generated from the field facts of the parser, so it lists
// the fields of that release and nothing else. It only constrains what the
// parser constrains as strictly: field names, the envelope, the shape of
// nested objects and the limits the release enforces. Everything the parser
// reads leniently (action and operator names are case-insensitive, option
// names it does not know only warn) stays open, so the schema never rejects
// a policy the parser accepts.
func buildSchema(rel Release) ([]byte, error) {
	if !rel.Supported() {
		return nil, fmt.Errorf("tetragon: release %q is not supported", rel)
	}

	m := releaseOf(rel)
	limits := limitsByRelease[rel]

	names := func(s *schema) []string { return s.namesIn(m) }

	def := func(s *schema, title string, props map[string]any) omap {
		return schemaOf(title, names(s), props)
	}

	nullableStr := omap{{"type", []string{"string", "null"}}}
	nullableMap := omap{{"type", []string{"object", "null"}}}
	nullableArr := omap{{"type", []string{"array", "null"}}}

	pidValues := omap{{"type", []string{"array", "null"}}}
	if limits.pidValuesFatal {
		pidValues = pidValues.with("maxItems", maxPIDValues)
	}

	tpName := nullableStr
	if limits.tracepointNamePattern {
		tpName = omap{{"type", "string"}, {"pattern", tracepointName.String()}}
	}

	var optionNames []string

	for _, o := range optionDefs {
		if o.in&m != 0 {
			optionNames = append(optionNames, o.name)
		}
	}

	defs := omap{
		{"metadata", def(schemaMetadata, "metadata", map[string]any{
			"name":        nullableStr,
			"namespace":   nullableStr,
			"labels":      nullableMap,
			"annotations": nullableMap,
		}).with("required", []string{"name"})},
		{"spec", def(schemaSpec, "spec", map[string]any{
			"kprobes":           arrayOf("kprobe"),
			"tracepoints":       arrayOf("tracepoint"),
			"lsmhooks":          arrayOf("lsmhook"),
			"uprobes":           arrayOf("uprobe"),
			"usdts":             arrayOf("usdt"),
			"lists":             arrayOf("list"),
			"options":           arrayOf("option"),
			"podSelector":       schemaNullable(schemaRef("labelSelector")),
			"containerSelector": schemaNullable(schemaRef("labelSelector")),
		})},
		{"kprobe", def(schemaKprobe, "kprobe", map[string]any{
			"call":      nullableStr,
			"args":      arrayOf("argument"),
			"selectors": arrayOf("selector"),
			"returnArg": schemaNullable(schemaRef("argument")),
			"ignore":    schemaNullable(schemaRef("ignore")),
			"tags":      nullableArr,
		}).with("required", []string{"call"})},
		{"tracepoint", def(schemaTracepoint, "tracepoint", map[string]any{
			"subsystem": tpName,
			"event":     tpName,
			"args":      arrayOf("argument"),
			"selectors": arrayOf("selector"),
			"tags":      nullableArr,
		}).with("required", []string{"subsystem", "event"})},
		{"lsmhook", def(schemaLSM, "lsmhook", map[string]any{
			"hook":      nullableStr,
			"args":      arrayOf("argument"),
			"selectors": arrayOf("selector"),
			"tags":      nullableArr,
		}).with("required", []string{"hook"})},
		{"uprobe", def(schemaUprobe, "uprobe", map[string]any{
			"path":          nullableStr,
			"symbols":       nullableArr,
			"offsets":       nullableArr,
			"addrs":         nullableArr,
			"refCtrOffsets": nullableArr,
			"args":          arrayOf("argument"),
			"selectors":     arrayOf("selector"),
			"returnArg":     schemaNullable(schemaRef("argument")),
			"ignore":        schemaNullable(schemaRef("uprobeIgnore")),
			"btfPath":       nullableStr,
			"binaryDigests": nullableArr,
			"tags":          nullableArr,
		}).with("required", []string{"path"})},
		{"usdt", def(schemaUSDT, "usdt", map[string]any{
			"path":      nullableStr,
			"provider":  nullableStr,
			"name":      nullableStr,
			"args":      arrayOf("argument"),
			"selectors": arrayOf("selector"),
			"btfPath":   nullableStr,
			"tags":      nullableArr,
		}).with("required", []string{"path", "provider", "name"})},
		{"ignore", def(schemaIgnore, "ignore", nil)},
		{"argument", def(schemaArg, "argument", nil)},
		{"selector", def(schemaSelector, "selector", map[string]any{
			"matchPIDs":              arrayOf("pidFilter"),
			"matchArgs":              arrayOf("argFilter"),
			"matchReturnArgs":        arrayOf("argFilter"),
			"matchActions":           arrayOf("action"),
			"matchReturnActions":     arrayOf("action"),
			"matchBinaries":          arrayOf("binaryFilter"),
			"matchParentBinaries":    arrayOf("binaryFilter"),
			"matchNamespaces":        arrayOf("namespaceFilter"),
			"matchNamespaceChanges":  arrayOf("namespaceChangeFilter"),
			"matchCapabilities":      arrayOf("capabilityFilter"),
			"matchCapabilityChanges": arrayOf("capabilityFilter"),
		})},
		{"pidFilter", def(schemaPID, "matchPIDs entry", map[string]any{"values": pidValues}).
			with("required", []string{"operator", "values"})},
		{"argFilter", def(schemaArgFilter, "argument filter", nil)},
		{"binaryFilter", def(schemaBinary, "binary filter", nil)},
		{"namespaceFilter", def(schemaNamespace, "namespace filter", nil)},
		{"namespaceChangeFilter", def(schemaNamespaceChange, "namespace change filter", nil)},
		{"capabilityFilter", def(schemaCapability, "capability filter", nil)},
		{"action", def(schemaAction, "action", map[string]any{
			// The parser looks the name up in lower case, so the spellings
			// are listed as examples and not as an enum.
			"action": omap{{"type", []string{"string", "null"}}, {"examples", actionSpellings(rel)}},
		})},
		{"list", def(schemaList, "list", nil)},
		{"option", def(schemaOption, "option", map[string]any{
			// The parser only warns about an option it does not read.
			"name": omap{{"type", []string{"string", "null"}}, {"examples", optionNames}},
		}).with("required", []string{"name"})},
		{"labelSelector", def(schemaLabelSelector, "label selector", map[string]any{
			"matchLabels":      nullableMap,
			"matchExpressions": arrayOf("labelRequirement"),
		})},
		{"labelRequirement", def(schemaLabelRequirement, "label requirement", nil)},
	}

	if len(names(schemaUprobeIgnore)) > 0 {
		defs = append(defs, kv{"uprobeIgnore", def(schemaUprobeIgnore, "uprobe ignore", nil)})
	}

	root := omap{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"$id", schemaID + string(rel) + ".json"},
		{"title", "TracingPolicy " + string(rel)},
		{"description", describeSchema(rel)},
		{"type", "object"},
		{"additionalProperties", false},
		{"required", []string{"apiVersion", "kind", "metadata", "spec"}},
		{"properties", schemaEnvelopeProps(m)},
		{"$defs", defs},
	}

	b, err := marshalNoEscape(root)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer

	if err := json.Indent(&out, bytes.TrimSuffix(b, []byte("\n")), "", "  "); err != nil {
		return nil, err
	}

	out.WriteByte('\n')

	return out.Bytes(), nil
}

// schemaEnvelopeProps are the properties of the policy document.
func schemaEnvelopeProps(m relMask) omap {
	props := map[string]any{
		"apiVersion": omap{{"const", APIVersion}},
		"kind":       omap{{"enum", []string{string(KindTracingPolicy), string(KindTracingPolicyNamespaced)}}},
		"metadata":   schemaRef("metadata"),
		"spec":       schemaRef("spec"),
	}

	var out omap

	for _, n := range schemaEnvelope.namesIn(m) {
		v, ok := props[n]
		if !ok {
			v = omap{}
		}

		out = append(out, kv{n, v})
	}

	return out
}

// describeSchema is the description of the schema of rel.
func describeSchema(rel Release) string {
	var b strings.Builder

	fmt.Fprintf(&b, "Structure of a Tetragon %s TracingPolicy or TracingPolicyNamespaced file. ", rel)
	b.WriteString("Generated from the field facts of the parser in github.com/tehmaze/bpf/tetragon; it lists only the fields of this release. ")
	b.WriteString("The parser remains the source of truth: it also checks values, enums, operators (read case-insensitively), argument types, the width of argValue, empty Postfix values and the rules between fields, which this schema leaves open.")

	return b.String()
}
