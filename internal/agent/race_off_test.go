//go:build !race

package agent

// raceScale divides the size of the heaviest tests under the race
// detector; without it they run at full size.
const raceScale = 1
