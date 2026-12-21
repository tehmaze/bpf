//go:build !race

package testenv

// race is set when the test binary is built with the race detector.
const race = false
