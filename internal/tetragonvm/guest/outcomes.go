package guest

import (
	"encoding/json"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

func marshalOutcomes(o *scenario.Outcomes) ([]byte, error) {
	return json.MarshalIndent(o, "", "  ")
}
