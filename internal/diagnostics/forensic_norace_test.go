//go:build !race

package diagnostics

func raceInstrumentationEnabled() bool {
	return false
}
