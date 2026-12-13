// Package sealing carries engine server keys between the Core and the
// Agent (the Core's ADR-0035) without either side's command store ever
// holding one in clear.
//
// The Agent has an X25519 sealing key of its own, generated on the node
// and kept in STATE_DIR (mode 0600); it reports the public half in every
// heartbeat. The Core seals a server private key to it (EnsureEngine), and
// the Agent seals an exported key to the public key the Core names
// (ExportEngineKey). Both directions are single-shot HPKE (RFC 9180) with
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. The info string
// names the direction, the node and the engine, so a ciphertext opens for
// one node, one engine and one direction only. All of it must stay equal
// to routevpn-core internal/engines/crypto.go.
package sealing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtlbd/routevpn-agent/internal/identity"
)

// File is the sealing key's file in STATE_DIR.
const File = "sealing.key"

// The info prefix and directions. Never change them: the Core uses the
// same strings.
const (
	infoPrefix = "routevpn engine key v1"
	toAgent    = "core-to-agent"
	toCore     = "agent-to-core"
)

// SealedSize is the size of a sealed 32-byte key: the 32-byte
// encapsulated key, the key and the 16-byte tag.
const SealedSize = 32 + 32 + 16

// Errors. None carries key material.
var (
	ErrOpen      = errors.New("sealing: the sealed key could not be opened (sealed to another sealing key, node or engine?)")
	ErrRecipient = errors.New("sealing: the recipient key is not a 32-byte X25519 public key")
)

// Key is the Agent's sealing key pair.
type Key struct{ priv *ecdh.PrivateKey }

// Public is the public half, as the heartbeat reports it.
func (k *Key) Public() []byte { return k.priv.PublicKey().Bytes() }

// LoadOrCreate reads dir/sealing.key, or generates the key and writes it
// (mode 0600) when there is none; created says which. A file that exists
// but cannot be used is an error: generating a new key then would silently
// make the Core's sealed keys unreadable.
func LoadOrCreate(dir string) (k *Key, created bool, err error) {
	path := filepath.Join(dir, File)
	raw, err := os.ReadFile(path) //nolint:gosec // the state directory from the configuration
	switch {
	case err == nil:
		k, err := parse(raw)
		if err != nil {
			return nil, false, fmt.Errorf("sealing: %s: %w", path, err)
		}
		return k, false, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, false, fmt.Errorf("sealing: %w", err)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("sealing: generating the key: %w", err)
	}
	text := []byte(base64.StdEncoding.EncodeToString(priv.Bytes()) + "\n")
	err = identity.WriteFileAtomic(path, text, 0o600)
	clear(text)
	if err != nil {
		return nil, false, fmt.Errorf("sealing: writing %s: %w", path, err)
	}
	return &Key{priv: priv}, true, nil
}

func parse(raw []byte) (*Key, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	defer clear(b)
	if err != nil || len(b) != 32 {
		return nil, errors.New("not a base64 32-byte key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, errors.New("not an X25519 key")
	}
	return &Key{priv: priv}, nil
}

func info(direction, nodeID, engineID string) []byte {
	var b bytes.Buffer
	b.WriteString(infoPrefix)
	b.WriteByte(' ')
	b.WriteString(direction)
	b.WriteByte(0)
	b.WriteString(nodeID)
	b.WriteByte(0)
	b.WriteString(engineID)
	return b.Bytes()
}

// Open opens a server private key the Core sealed to this Agent for one
// engine (EnsureEngine.sealed_private_key). The caller clears the result.
func (k *Key) Open(sealed []byte, nodeID, engineID string) ([]byte, error) {
	sk, err := hpke.NewDHKEMPrivateKey(k.priv)
	if err != nil {
		return nil, err
	}
	private, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info(toAgent, nodeID, engineID), sealed)
	if err != nil || len(private) != 32 {
		clear(private)
		return nil, ErrOpen
	}
	return private, nil
}

// SealToCore seals an engine's server private key to the Core's export
// key (ExportEngineKey.recipient_public_key).
func SealToCore(recipient []byte, nodeID, engineID string, private []byte) ([]byte, error) {
	if len(recipient) != 32 {
		return nil, ErrRecipient
	}
	pub, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, ErrRecipient
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrRecipient
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info(toCore, nodeID, engineID), private)
}
