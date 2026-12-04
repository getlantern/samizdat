package samizdat

import (
	_ "embed"
	"math/rand/v2"
	"sync"

	"github.com/getlantern/samizdat/internal/shapingmodel"
)

// The model, packet cap, and sampling order are part of the wire protocol.
// Changes that affect draws require a new version alongside the old one.
//
//go:generate go run ./cmd/shapingmodel -pack shaping_model.bin.gz -out shaping_model.bin
//go:embed shaping_model.bin
var shapingModelData string

const shapingMaxPacket = shapingmodel.MaxPacket

type shapingModel shapingmodel.Model

var loadShapingModel = sync.OnceValues(func() (shapingModel, error) {
	model, err := shapingmodel.Open(shapingModelData)
	return shapingModel(model), err
})

func (m shapingModel) schedule(rng *rand.Rand, n int, clientFirst bool) []int {
	return shapingmodel.Model(m).Schedule(rng, n, clientFirst)
}
