package awg

import (
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[redacted]"

// secretKey is a 32-byte secret: an engine's server private key. It never
// prints, logs or marshals its bytes (G1); wipe clears it.
type secretKey [32]byte

func (secretKey) String() string               { return redacted }
func (secretKey) GoString() string             { return redacted }
func (secretKey) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (secretKey) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (secretKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (secretKey) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, redacted) }
func (k *secretKey) wipe()                     { clear(k[:]) }
func (k *secretKey) isZero() bool              { return *k == secretKey{} }
func (k *secretKey) bytes() []byte             { return append([]byte(nil), k[:]...) }
func (k *secretKey) set(b []byte)              { copy(k[:], b) }
