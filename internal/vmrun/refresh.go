package vmrun

import (
	"context"
	"fmt"
	"regexp"
)

// Refresh resolves each series (e.g. "6.1") to its newest patch tag and that
// tag's digest. Series without a patch tag fall back to the bare series tag.
func Refresh(ctx context.Context, reg *Registry, series []string) ([]Kernel, error) {
	tags, err := reg.Tags(ctx)
	if err != nil {
		return nil, err
	}
	var out []Kernel
	for _, s := range series {
		tag, ok := newestPatch(tags, s)
		if !ok {
			return nil, fmt.Errorf("no image for kernel series %s", s)
		}
		d, err := reg.Digest(ctx, tag)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tag, err)
		}
		out = append(out, Kernel{Version: s, Tag: tag, Digest: d})
	}
	return out, nil
}

// newestPatch picks the highest "series.N" tag, or the series tag itself.
func newestPatch(tags []string, series string) (string, bool) {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(series) + `\.[0-9]+$`)
	best, found := "", false
	for _, t := range tags {
		if re.MatchString(t) && (!found || CompareVersions(t, best) > 0) {
			best, found = t, true
		}
	}
	if found {
		return best, true
	}
	for _, t := range tags {
		if t == series {
			return t, true
		}
	}
	return "", false
}
