package suites

import (
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/vectors"
)

// The generator that the files name.
const generator = "sage-core-vectors " + string(core.V0_9_0_Draft1_1)

// NewRunner returns the runner that checks and generates every file of
// sage-spec v1/vectors.
func NewRunner() (*vectors.Runner, error) {
	suites := []vectors.Suite{jcsSuite(), rfc9421Suite(), transportSuite()}
	for _, suite := range []func() (vectors.Suite, error){cryptoSuite, hpkeSuite, sessionSuite, didSuite} {
		s, err := suite()
		if err != nil {
			return nil, err
		}
		suites = append(suites, s)
	}
	return vectors.New(generator, suites, core.WithSpecVersion(string(core.V0_9_0_Draft1_1)))
}
