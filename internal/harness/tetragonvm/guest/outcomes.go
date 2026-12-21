package guest

import (
	"encoding/json"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

func marshalOutcomes(o *scenario.Outcomes) ([]byte, error) {
	return json.MarshalIndent(o, "", "  ")
}
