//go:build awg && !awgadapter

package awggate

import "testing"

// newAdapter is nil without the Agent's adapter (internal/engine/awg):
// run.sh adds the tag awgadapter once that package is in the tree, and
// adapter_test.go is built instead of this file.
func newAdapter(testing.TB, config, int) applier { return nil }
