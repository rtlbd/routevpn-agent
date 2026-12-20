//go:build race

package agent

// raceScale divides the size of the heaviest tests under the race
// detector, which makes them about ten times slower.
const raceScale = 8
